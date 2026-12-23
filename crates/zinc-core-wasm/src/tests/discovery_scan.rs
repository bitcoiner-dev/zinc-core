#[cfg(test)]
mod tests {
    fn run_async<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime")
            .block_on(future)
    }

    #[test]
    fn receive_scan_detects_non_zero_address_activity() {
        let is_active = run_async(crate::account_is_active_from_receive_scan(
            200,
            |index| async move { index == 37 },
        ));

        assert!(
            is_active,
            "scan should detect activity on later derived address"
        );
    }

    #[test]
    fn receive_scan_returns_false_when_all_addresses_are_empty() {
        let is_active = run_async(crate::account_is_active_from_receive_scan(
            200,
            |_index| async move { false },
        ));

        assert!(
            !is_active,
            "scan should remain inactive when no address has history"
        );
    }

    #[test]
    fn receive_scan_enforces_minimum_depth_of_one() {
        let is_active = run_async(crate::account_is_active_from_receive_scan(
            0,
            |index| async move { index == 0 },
        ));

        assert!(is_active, "zero depth should still check address index 0");
    }

    #[test]
    fn receive_scan_with_depth_one_checks_only_main_address() {
        let is_active = run_async(crate::account_is_active_from_receive_scan(
            1,
            |index| async move { index == 1 },
        ));

        assert!(
            !is_active,
            "depth=1 must not scan derived addresses beyond index 0"
        );
    }

    #[test]
    fn strict_receive_scan_does_not_treat_errors_as_inactive() {
        let result = run_async(crate::account_is_active_from_receive_scan_strict(
            2,
            |index| async move {
                if index == 0 {
                    Err(crate::AccountDiscoveryProbeError::Backend)
                } else {
                    Ok(false)
                }
            },
        ));

        assert_eq!(result, Err(crate::AccountDiscoveryProbeError::Backend));
    }

    #[test]
    fn strict_receive_scan_accepts_conclusive_activity_despite_peer_error() {
        let result = run_async(crate::account_is_active_from_receive_scan_strict(
            2,
            |index| async move {
                if index == 0 {
                    Err(crate::AccountDiscoveryProbeError::Backend)
                } else {
                    Ok(true)
                }
            },
        ));

        assert_eq!(result, Ok(true));
    }

    #[test]
    fn strict_receive_scan_preserves_deadline_errors() {
        let result = run_async(crate::account_is_active_from_receive_scan_strict(
            1,
            |_index| async move { Err(crate::AccountDiscoveryProbeError::Deadline) },
        ));

        assert_eq!(result, Err(crate::AccountDiscoveryProbeError::Deadline));
    }

    #[test]
    fn strict_receive_scan_reports_the_first_active_address_index() {
        let result = run_async(crate::first_active_receive_index_from_scan_strict(
            40,
            |index| async move { Ok(index == 27) },
        ));

        assert_eq!(result, Ok(Some(27)));
    }

    #[test]
    fn strict_receive_index_scan_never_collapses_backend_failure_to_empty() {
        let result = run_async(crate::first_active_receive_index_from_scan_strict(
            20,
            |index| async move {
                if index == 7 {
                    Err(crate::AccountDiscoveryProbeError::Backend)
                } else {
                    Ok(false)
                }
            },
        ));

        assert_eq!(result, Err(crate::AccountDiscoveryProbeError::Backend));
    }

    #[test]
    fn discovery_tracker_reports_empty_probe_progress_without_expanding_active_frontier() {
        let mut tracker = crate::AccountDiscoveryTracker::default();

        assert_eq!(tracker.record_probe(0, true), 1);
        assert_eq!(tracker.record_probe(1, false), 1);
        assert_eq!(tracker.record_probe(2, true), 3);
        assert_eq!(tracker.discovered_count(), 3);
        assert_eq!(tracker.scanned_accounts, 3);
        assert!(!tracker.gap_reached(2));
        for index in 3..23 {
            assert_eq!(tracker.record_probe(index, false), 3);
        }
        assert!(tracker.gap_reached(20));
        assert_eq!(tracker.scanned_accounts, 23);
    }

    #[test]
    fn discovery_tracker_stops_only_after_the_full_trailing_gap() {
        let mut tracker = crate::AccountDiscoveryTracker::default();
        tracker.record_probe(0, true);
        tracker.record_probe(1, false);
        assert!(!tracker.gap_reached(2));
        tracker.record_probe(2, false);
        assert!(tracker.gap_reached(2));
        assert_eq!(tracker.discovered_count(), 1);
    }

    #[test]
    fn strict_dual_role_probe_fails_closed_when_either_role_errors() {
        assert_eq!(
            crate::combine_strict_role_probe_results(
                Err(crate::AccountDiscoveryProbeError::Backend),
                Ok(true),
            ),
            Err(crate::AccountDiscoveryProbeError::Backend),
        );
        assert_eq!(
            crate::combine_strict_role_probe_results(
                Ok(true),
                Err(crate::AccountDiscoveryProbeError::Deadline),
            ),
            Err(crate::AccountDiscoveryProbeError::Deadline),
        );
        assert_eq!(
            crate::combine_strict_role_probe_results(Ok(false), Ok(true)),
            Ok(true),
        );
        assert_eq!(
            crate::combine_strict_role_probe_results(Ok(false), Ok(false)),
            Ok(false),
        );
    }

    #[test]
    fn batched_first_active_index_scan_resolves_200_empty_dual_change_addresses_in_two_calls() {
        let batches: Vec<Vec<String>> = (0..200)
            .map(|i| vec![format!("tr-{i}"), format!("pay-{i}")])
            .collect();
        let mut calls = 0usize;
        let result = run_async(crate::find_first_active_index_batched(
            &batches,
            300,
            |group| {
                assert!(group.len() <= 300);
                calls += 1;
                async move { Ok(false) }
            },
        ));
        assert_eq!(result, Ok(None));
        assert_eq!(
            calls, 2,
            "400 empty change addresses must resolve in 2 batched POSTs instead of 400 GETs"
        );
    }

    #[test]
    fn batched_first_active_index_scan_bisects_exact_lowest_active_index_and_fails_closed() {
        let batches: Vec<Vec<String>> = (0..200)
            .map(|i| vec![format!("tr-{i}"), format!("pay-{i}")])
            .collect();
        let mut calls = 0usize;
        let result = run_async(crate::find_first_active_index_batched(
            &batches,
            300,
            |group| {
                calls += 1;
                let active = group.iter().any(|a| a == "pay-173" || a == "tr-190");
                async move { Ok(active) }
            },
        ));
        assert_eq!(result, Ok(Some(173)));
        assert!(
            calls <= 10,
            "bisecting index 173 across 200 indices should take <=10 calls, got {calls}"
        );

        let err = run_async(crate::find_first_active_index_batched(
            &batches,
            300,
            |_group| async move { Err(crate::AccountDiscoveryProbeError::Backend) },
        ));
        assert_eq!(err, Err(crate::AccountDiscoveryProbeError::Backend));
    }

    #[test]
    fn multi_account_batch_packing_cuts_index_and_account_restore_scans_without_crossing_gap() {
        // Index mode (2 addrs/account), Account 0 active + 20-account gap -> 2 calls total!
        assert_eq!(
            crate::plan_restore_account_batch_len(0, 100, 0, 20, 2, 300),
            1
        );
        assert_eq!(
            crate::plan_restore_account_batch_len(1, 100, 0, 20, 2, 300),
            20
        );
        // Account mode Dual (40 addrs/account), gap 20 -> 7 + 7 + 6 = 3 calls instead of 20!
        assert_eq!(
            crate::plan_restore_account_batch_len(1, 100, 0, 20, 40, 300),
            7
        );
        assert_eq!(
            crate::plan_restore_account_batch_len(8, 100, 7, 20, 40, 300),
            7
        );
        assert_eq!(
            crate::plan_restore_account_batch_len(15, 100, 14, 20, 40, 300),
            6
        );
        // Never probes past remaining gap!
        assert_eq!(
            crate::plan_restore_account_batch_len(5, 100, 19, 20, 2, 300),
            1
        );

        // Verify find_active_accounts_in_batch resolves 20 empty accounts in 1 call
        // and splits accurately when multiple accounts are active.
        let empty_20: Vec<Vec<String>> = (1..=20)
            .map(|acct| vec![format!("a{acct}-tr"), format!("a{acct}-pay")])
            .collect();
        let mut calls = 0usize;
        let flags = run_async(crate::find_active_accounts_in_batch(&empty_20, |group| {
            assert_eq!(group.len(), 40);
            calls += 1;
            async move { Ok(false) }
        }))
        .unwrap();
        assert_eq!(flags, vec![false; 20]);
        assert_eq!(calls, 1);

        let mut split_calls = 0usize;
        let flags = run_async(crate::find_active_accounts_in_batch(&empty_20, |group| {
            split_calls += 1;
            let hit = group.iter().any(|a| a == "a3-pay" || a == "a18-tr");
            async move { Ok(hit) }
        }))
        .unwrap();
        let expected: Vec<bool> = (1..=20).map(|a| a == 3 || a == 18).collect();
        assert_eq!(flags, expected);
        assert!(split_calls < 20, "binary split should beat linear scan");

        // Known-active bisect skips the redundant top-level group check:
        // 20 indices take ceil(log2(20)) = 5 calls (not 6).
        let per_index: Vec<Vec<String>> = (0..20)
            .map(|i| vec![format!("tr-{i}"), format!("pay-{i}")])
            .collect();
        let mut bisect_calls = 0usize;
        let idx = run_async(crate::bisect_first_active_index(
            &per_index,
            0,
            per_index.len(),
            |group| {
                bisect_calls += 1;
                let hit = group.iter().any(|a| a == "pay-11");
                async move { Ok(hit) }
            },
        ))
        .unwrap();
        assert_eq!(idx, 11);
        assert!(
            bisect_calls <= 5,
            "known-active bisect over 20 indices should take <=5 calls, got {bisect_calls}"
        );
    }
}
