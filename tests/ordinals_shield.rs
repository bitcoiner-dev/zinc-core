#[cfg(test)]
mod tests {
    use bitcoin::psbt::Input;
    use bitcoin::{OutPoint, Psbt, Transaction, TxIn, TxOut, Txid};
    use std::collections::HashSet;
    use std::str::FromStr;
    use zinc_core::ordinals::shield::{analyze_psbt_with_scope, audit_psbt, is_safe_to_spend};
    use zinc_core::ordinals::OrdError;

    fn make_outpoint(i: u8) -> OutPoint {
        let hash = format!("{i:064x}");
        OutPoint::new(Txid::from_str(&hash).unwrap(), 0)
    }

    fn build_test_psbt(inputs: Vec<(OutPoint, Option<TxOut>)>) -> Psbt {
        let unsigned_tx = Transaction {
            version: bitcoin::transaction::Version(2),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: inputs
                .iter()
                .map(|(outpoint, _)| TxIn {
                    previous_output: *outpoint,
                    script_sig: Default::default(),
                    sequence: Default::default(),
                    witness: Default::default(),
                })
                .collect(),
            output: vec![TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        };

        let psbt_inputs = inputs
            .into_iter()
            .map(|(_, maybe_utxo)| Input {
                witness_utxo: maybe_utxo,
                ..Input::default()
            })
            .collect();

        Psbt {
            unsigned_tx,
            version: 0,
            xpub: Default::default(),
            proprietary: Default::default(),
            unknown: Default::default(),
            inputs: psbt_inputs,
            outputs: vec![Default::default()],
        }
    }

    #[test]
    fn test_is_safe_to_spend() {
        let inscribed = make_outpoint(1);
        let safe = make_outpoint(2);

        let mut set = HashSet::new();
        set.insert(inscribed);

        assert!(!is_safe_to_spend(&inscribed, &set));
        assert!(is_safe_to_spend(&safe, &set));
    }

    #[test]
    fn test_audit_psbt_warn_only_for_unsafe() {
        let inscribed = make_outpoint(1);
        let mut set = HashSet::new();
        set.insert(inscribed);

        // Create a dummy PSBT with one inscribed input
        let psbt = Psbt {
            unsigned_tx: Transaction {
                version: bitcoin::transaction::Version(2),
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: inscribed,
                    script_sig: Default::default(),
                    sequence: Default::default(),
                    witness: Default::default(),
                }],
                output: vec![],
            },
            version: 0,
            xpub: Default::default(),
            proprietary: Default::default(),
            unknown: Default::default(),
            inputs: vec![Input {
                witness_utxo: Some(bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(1000),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }),
                ..Input::default()
            }],
            outputs: vec![],
        };

        // Create explicit map for audit_psbt
        let mut known_inscriptions = std::collections::HashMap::new();
        known_inscriptions.insert(
            (inscribed.txid, inscribed.vout),
            vec![("inscription-id".to_string(), 0)],
        );

        let result = audit_psbt(&psbt, &known_inscriptions, None, bitcoin::Network::Regtest);
        assert!(
            result.is_ok(),
            "warn-only policy should not reject risky PSBTs at audit stage"
        );
    }

    #[test]
    fn test_audit_psbt_scope_missing_metadata_fails() {
        let input0 = make_outpoint(10);
        let input1 = make_outpoint(11);
        let psbt = build_test_psbt(vec![
            (
                input0,
                Some(TxOut {
                    value: bitcoin::Amount::from_sat(2_000),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }),
            ),
            (input1, None),
        ]);

        let scope = vec![1usize];
        let result = audit_psbt(
            &psbt,
            &std::collections::HashMap::new(),
            Some(scope.as_slice()),
            bitcoin::Network::Regtest,
        );

        let err = result.expect_err("scoped input missing metadata should fail");
        assert!(matches!(err, OrdError::InvalidData(_)));
    }

    #[test]
    fn test_audit_psbt_scope_ignores_unscoped_missing_metadata() {
        let input0 = make_outpoint(20);
        let input1 = make_outpoint(21);
        let psbt = build_test_psbt(vec![
            (input0, None),
            (
                input1,
                Some(TxOut {
                    value: bitcoin::Amount::from_sat(2_500),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }),
            ),
        ]);

        let scope = vec![1usize];
        let result = audit_psbt(
            &psbt,
            &std::collections::HashMap::new(),
            Some(scope.as_slice()),
            bitcoin::Network::Regtest,
        );

        assert!(
            result.is_ok(),
            "scoped audit should not fail because unrelated unscoped input is missing metadata"
        );
    }

    #[test]
    fn test_audit_psbt_scope_out_of_bounds_fails() {
        let input0 = make_outpoint(30);
        let psbt = build_test_psbt(vec![(
            input0,
            Some(TxOut {
                value: bitcoin::Amount::from_sat(3_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }),
        )]);

        let scope = vec![5usize];
        let result = audit_psbt(
            &psbt,
            &std::collections::HashMap::new(),
            Some(scope.as_slice()),
            bitcoin::Network::Regtest,
        );

        let err = result.expect_err("out-of-bounds scope must fail");
        assert!(matches!(err, OrdError::InvalidData(_)));
    }

    #[test]
    fn test_analyze_psbt_with_scope_adds_partial_scope_warning() {
        let input0 = make_outpoint(40);
        let input1 = make_outpoint(41);
        let psbt = build_test_psbt(vec![
            (input0, None),
            (
                input1,
                Some(TxOut {
                    value: bitcoin::Amount::from_sat(5_000),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }),
            ),
        ]);

        let scope = vec![1usize];
        let analysis = analyze_psbt_with_scope(
            &psbt,
            &std::collections::HashMap::new(),
            Some(scope.as_slice()),
            bitcoin::Network::Regtest,
        )
        .expect("scoped analysis should succeed");

        assert!(
            analysis
                .warnings
                .iter()
                .any(|w| w.contains("Partial-scope audit")),
            "expected partial-scope warning, got: {:?}",
            analysis.warnings
        );
    }

    #[test]
    fn test_analyze_psbt_marks_input_value_overflow_unreliable() {
        let psbt = build_test_psbt(vec![
            (
                make_outpoint(50),
                Some(TxOut {
                    value: bitcoin::Amount::from_sat(u64::MAX),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }),
            ),
            (
                make_outpoint(51),
                Some(TxOut {
                    value: bitcoin::Amount::from_sat(1),
                    script_pubkey: bitcoin::ScriptBuf::new(),
                }),
            ),
        ]);

        let analysis = analyze_psbt_with_scope(
            &psbt,
            &std::collections::HashMap::new(),
            None,
            bitcoin::Network::Regtest,
        )
        .expect("overflow must produce a fail-closed analysis, not panic");

        assert!(!analysis.sat_flow_reliable);
        assert!(analysis
            .warnings
            .iter()
            .any(|warning| warning.contains("overflow")));
    }

    #[test]
    fn test_analyze_psbt_marks_output_value_overflow_unreliable() {
        let mut psbt = build_test_psbt(vec![(
            make_outpoint(52),
            Some(TxOut {
                value: bitcoin::Amount::from_sat(u64::MAX),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }),
        )]);
        psbt.unsigned_tx.output = vec![
            TxOut {
                value: bitcoin::Amount::from_sat(u64::MAX),
                script_pubkey: bitcoin::ScriptBuf::new(),
            },
            TxOut {
                value: bitcoin::Amount::from_sat(1),
                script_pubkey: bitcoin::ScriptBuf::new(),
            },
        ];
        psbt.outputs = vec![Default::default(), Default::default()];

        let analysis = analyze_psbt_with_scope(
            &psbt,
            &std::collections::HashMap::new(),
            None,
            bitcoin::Network::Regtest,
        )
        .expect("overflow must produce a fail-closed analysis, not panic");

        assert!(!analysis.sat_flow_reliable);
        assert!(analysis
            .warnings
            .iter()
            .any(|warning| warning.contains("overflow")));
    }

    /// The envelope header: `OP_FALSE OP_IF "ord"`.
    const ENVELOPE_HEADER: [u8; 6] = [0x00, 0x63, 0x03, 0x6f, 0x72, 0x64];

    /// Analyze a PSBT, as a site would supply it, whose one input reveals
    /// `leaf`. The analysis is bounded so a regression fails the test.
    fn new_inscriptions_for_leaf(leaf: Vec<u8>) -> Vec<(String, String)> {
        let key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let control = bitcoin::taproot::ControlBlock::decode(
            &<Vec<u8> as bitcoin::hex::FromHex>::from_hex(&format!("c0{key}")).unwrap(),
        )
        .unwrap();
        let mut psbt = build_test_psbt(vec![(
            make_outpoint(1),
            Some(TxOut {
                value: bitcoin::Amount::from_sat(10_000),
                script_pubkey: bitcoin::ScriptBuf::from_hex(&format!("5120{key}")).unwrap(),
            }),
        )]);
        psbt.inputs[0].tap_scripts.insert(
            control,
            (
                bitcoin::ScriptBuf::from_bytes(leaf),
                bitcoin::taproot::LeafVersion::TapScript,
            ),
        );
        let psbt = Psbt::deserialize(&psbt.serialize()).unwrap();

        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let analysis = analyze_psbt_with_scope(
                &psbt,
                &std::collections::HashMap::new(),
                None,
                bitcoin::Network::Regtest,
            );
            // The receiver is gone only if the test already timed out.
            let _ = sender.send(analysis);
        });
        receiver
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("the analysis returns promptly")
            .expect("the analysis succeeds")
            .new_inscriptions
            .into_iter()
            .map(|new| (new.content_type, new.body_base64))
            .collect()
    }

    fn leaf(after_header: &[u8]) -> Vec<u8> {
        [&ENVELOPE_HEADER[..], after_header].concat()
    }

    #[test]
    fn test_analysis_returns_for_non_push_opcodes_in_an_envelope() {
        let none: Vec<(String, String)> = Vec::new();
        let text = |body: &str| vec![("text/plain".to_string(), body.to_string())];
        let content_type = b"\x0atext/plain";

        // OP_1 (0x51) counts as a push of 1 in ord: here it is the content
        // type tag, then the content type value, then a body byte.
        assert_eq!(
            new_inscriptions_for_leaf(leaf(
                &[&[0x51][..], content_type, b"\x00\x02hi\x68"].concat()
            )),
            text("aGk=")
        );
        assert_eq!(
            new_inscriptions_for_leaf(leaf(b"\x01\x01\x51\x00\x02hi\x68")),
            [("\u{1}".to_string(), "aGk=".to_string())]
        );
        assert_eq!(
            new_inscriptions_for_leaf(leaf(
                &[&[0x01, 0x01][..], content_type, b"\x00\x51\x02hi\x68"].concat()
            )),
            text("AWhp")
        );

        // OP_DUP (0x76) is not a push: ord discards the envelope.
        assert_eq!(
            new_inscriptions_for_leaf(leaf(
                &[&[0x76][..], content_type, b"\x00\x02hi\x68"].concat()
            )),
            none
        );
        assert_eq!(
            new_inscriptions_for_leaf(leaf(b"\x01\x01\x76\x00\x02hi\x68")),
            none
        );
        assert_eq!(
            new_inscriptions_for_leaf(leaf(
                &[&[0x01, 0x01][..], content_type, b"\x00\x76\x02hi\x68"].concat()
            )),
            none
        );

        // Scripts that end inside the envelope or inside a push.
        for tail in [
            &[0x51][..],
            &[0x76],
            &[0x4c],
            &[0x4d, 0x01],
            &[0x4e, 0x01, 0, 0, 0, 0xaa],
        ] {
            assert_eq!(new_inscriptions_for_leaf(leaf(tail)), none, "{tail:02x?}");
        }
    }

    #[test]
    fn test_analysis_output_stays_linear_in_the_leaf_script() {
        // Pushes that each hold envelope header bytes as data: one body.
        let mut script = leaf(&[0x00]);
        for _ in 0..8_000 {
            script.push(0x07);
            script.extend_from_slice(&ENVELOPE_HEADER);
            script.push(0x00);
        }
        script.push(0x68);
        let length = script.len();

        let found = new_inscriptions_for_leaf(script);
        assert_eq!(found.len(), 1);
        assert!(found[0].1.len() <= length * 4 / 3 + 4);
    }

    /// A reveal like the inscription builder's: input 0 is the wallet's
    /// inscribed 546-sat coin, input 1 reveals `leaf`, one 546-sat output.
    fn reveal_onto_inscribed_coin(
        leaf: Vec<u8>,
        outputs: &[u64],
    ) -> zinc_core::ordinals::shield::AnalysisResult {
        let key = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let p2tr = bitcoin::ScriptBuf::from_hex(&format!("5120{key}")).unwrap();
        let control = bitcoin::taproot::ControlBlock::decode(
            &<Vec<u8> as bitcoin::hex::FromHex>::from_hex(&format!("c0{key}")).unwrap(),
        )
        .unwrap();
        let mut psbt = build_test_psbt(vec![
            (
                make_outpoint(1),
                Some(TxOut {
                    value: bitcoin::Amount::from_sat(546),
                    script_pubkey: p2tr.clone(),
                }),
            ),
            (
                make_outpoint(2),
                Some(TxOut {
                    value: bitcoin::Amount::from_sat(400),
                    script_pubkey: p2tr.clone(),
                }),
            ),
        ]);
        psbt.unsigned_tx.output = outputs
            .iter()
            .map(|value| TxOut {
                value: bitcoin::Amount::from_sat(*value),
                script_pubkey: p2tr.clone(),
            })
            .collect();
        psbt.outputs = vec![Default::default(); outputs.len()];
        psbt.inputs[1].tap_scripts.insert(
            control,
            (
                bitcoin::ScriptBuf::from_bytes(leaf),
                bitcoin::taproot::LeafVersion::TapScript,
            ),
        );
        let existing = format!("{}i0", make_outpoint(1).txid);
        let known =
            std::collections::HashMap::from([((make_outpoint(1).txid, 0), vec![(existing, 0u64)])]);
        analyze_psbt_with_scope(&psbt, &known, None, bitcoin::Network::Regtest).unwrap()
    }

    fn destination(analysis: &zinc_core::ordinals::shield::AnalysisResult) -> (Option<u32>, u64) {
        let found = analysis.new_inscriptions[0]
            .destination
            .as_ref()
            .expect("a reliable sat flow places the new inscription");
        (found.vout, found.offset)
    }

    #[test]
    fn test_new_inscription_follows_ords_pointer_rule() {
        let existing = format!("{}i0", make_outpoint(1).txid);
        // Pointer 0: the new inscription lands on the existing inscription's
        // sat, so both destinations agree.
        let analysis = reveal_onto_inscribed_coin(leaf(b"\x01\x02\x01\x00\x00\x02hi\x68"), &[546]);
        assert_eq!(destination(&analysis), (Some(0), 0));
        let old = &analysis.inscription_destinations[&existing];
        assert_eq!((old.vout, old.offset), (Some(0), 0));

        // No pointer: the first sat of input 1 is sat 546, past the only
        // output, so the new inscription goes to the fee.
        let analysis = reveal_onto_inscribed_coin(leaf(b"\x00\x02hi\x68"), &[546]);
        assert_eq!(destination(&analysis), (None, 0));
        // With a second output it lands at that output's first sat.
        let analysis = reveal_onto_inscribed_coin(leaf(b"\x00\x02hi\x68"), &[546, 330]);
        assert_eq!(destination(&analysis), (Some(1), 0));

        // A pointer below the total output value is honoured.
        let analysis =
            reveal_onto_inscribed_coin(leaf(b"\x01\x02\x02\x23\x02\x00\x02hi\x68"), &[546, 330]);
        assert_eq!(destination(&analysis), (Some(1), 1));
        let analysis =
            reveal_onto_inscribed_coin(leaf(b"\x01\x02\x02\x6b\x03\x00\x02hi\x68"), &[546, 330]);
        assert_eq!(destination(&analysis), (Some(1), 329));
        // One at the total output value (876) is ignored: input 1's first
        // sat is used instead.
        let analysis =
            reveal_onto_inscribed_coin(leaf(b"\x01\x02\x02\x6c\x03\x00\x02hi\x68"), &[546, 330]);
        assert_eq!(destination(&analysis), (Some(1), 0));
    }

    #[test]
    fn test_new_inscription_reports_its_delegate() {
        let mut tail = vec![0x01, 0x0b, 0x20];
        tail.extend((0u8..32).rev());
        tail.extend_from_slice(b"\x68");
        let analysis = reveal_onto_inscribed_coin(leaf(&tail), &[546, 330]);
        assert_eq!(
            analysis.new_inscriptions[0].delegate.as_deref(),
            Some("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1fi0")
        );
        assert_eq!(analysis.new_inscriptions[0].content_type, "Unknown");

        let json = serde_json::to_value(&analysis.new_inscriptions[0]).unwrap();
        assert_eq!(
            json["destination"],
            serde_json::json!({"vout": 1, "offset": 0})
        );
        let plain = reveal_onto_inscribed_coin(leaf(b"\x00\x02hi\x68"), &[546, 330]);
        assert!(serde_json::to_value(&plain.new_inscriptions[0])
            .unwrap()
            .get("delegate")
            .is_none());
    }
}
