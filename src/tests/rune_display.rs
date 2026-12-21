use crate::{
    builder::{Seed64, WalletBuilder},
    ordinals::types::{RuneBalance, RuneInfo},
};
use bitcoin::Network;

fn wallet() -> crate::ZincWallet {
    WalletBuilder::from_seed(Network::Regtest, Seed64::from_array([71; 64]))
        .build()
        .unwrap()
}

fn info(parent: Option<&str>, mintable: bool) -> RuneInfo {
    RuneInfo {
        id: "100:2".into(),
        spaced_rune: "TEST•RUNE".into(),
        divisibility: 0,
        symbol: None,
        parent: parent.map(str::to_string),
        terms_amount: None,
        terms_cap: None,
        mintable,
    }
}

#[test]
fn rune_display_preserves_unknown_parent_and_resolved_absence_without_authority() {
    let mut wallet = wallet();
    wallet.rune_balances = vec![RuneBalance {
        rune: "TESTRUNE".into(),
        amount: "17".into(),
        divisibility: Some(0),
        symbol: None,
        id: Some("100:2".into()),
    }];
    let view = serde_json::to_value(wallet.rune_balances_for_display()).unwrap();
    assert!(view[0].get("parent").is_none());
    assert!(view[0].get("parentResolved").is_none());
    assert_eq!(view[0]["amount"], "17");
    wallet.cache_rune_infos([info(Some("parenti0"), true)]);
    assert!(!wallet.rune_info("100:2").unwrap().mintable);
    let view = serde_json::to_value(wallet.rune_balances_for_display()).unwrap();
    assert_eq!(view[0]["parent"], "parenti0");
    assert_eq!(view[0]["parentResolved"], true);
    assert!(view[0].get("mintable").is_none());
    assert!(!wallet.ordinals_verified());
    wallet.cache_rune_infos([info(None, false)]);
    let view = serde_json::to_value(wallet.rune_balances_for_display()).unwrap();
    assert_eq!(view[0].get("parent"), Some(&serde_json::Value::Null));
    assert_eq!(view[0]["parentResolved"], true);
    assert!(!wallet.rune_info("100:2").unwrap().mintable);
    assert!(!wallet.ordinals_verified());
}

#[test]
fn rune_display_name_aliases_join_only_this_wallets_resolved_metadata() {
    let mut original = wallet();
    original.rune_balances = vec![RuneBalance {
        rune: "TESTRUNE".into(),
        amount: "17".into(),
        divisibility: Some(0),
        symbol: None,
        id: None,
    }];
    original.cache_rune_infos([info(Some("parenti0"), true)]);
    let view = serde_json::to_value(original.rune_balances_for_display()).unwrap();
    assert_eq!(view[0]["parent"], "parenti0");
    let mut other = wallet();
    other.rune_balances = original.rune_balances.clone();
    assert!(
        serde_json::to_value(other.rune_balances_for_display()).unwrap()[0]
            .get("parent")
            .is_none()
    );
    original.rune_balances[0].rune = "ANOTHER•RUNE".into();
    assert!(
        serde_json::to_value(original.rune_balances_for_display()).unwrap()[0]
            .get("parent")
            .is_none()
    );
    original.rune_balances[0].rune = "TEST•RUNE".into();
    original.rune_balances[0].id = Some("999:0".into());
    assert!(
        serde_json::to_value(original.rune_balances_for_display()).unwrap()[0]
            .get("parent")
            .is_none()
    );
}

#[tokio::test]
async fn rune_display_does_not_cache_dynamic_metadata_between_authoritative_scans() {
    use crate::ordinals::OrdClient;
    use serde_json::json;
    let mut server = mockito::Server::new_with_opts_async(Default::default()).await;
    let outpoints = [
        format!("{}:0", "22".repeat(32)),
        format!("{}:0", "33".repeat(32)),
    ];
    let outputs = server
        .mock("POST", "/outputs")
        .with_body(
            json!(outpoints
                .iter()
                .map(|op| json!({
                    "indexed":true,"outpoint":op,"value":330,"sat_ranges":[[10,340]],
                    "inscriptions":[],"runes":{"TESTRUNE":{"amount":5,"divisibility":0}}
                }))
                .collect::<Vec<_>>())
            .to_string(),
        )
        .expect(2)
        .create_async()
        .await;
    let client = OrdClient::new(server.url());
    for mintable in [true, false] {
        let rune = server
            .mock("GET", "/rune/TESTRUNE")
            .with_body(
                json!({
                    "id":"100:2","parent":null,"mintable":mintable,
                    "entry":{"spaced_rune":"TEST•RUNE","divisibility":0}
                })
                .to_string(),
            )
            .expect(1)
            .create_async()
            .await;
        let result = client
            .resolve_assets_for_outpoints(&outpoints)
            .await
            .unwrap();
        assert_eq!(result.rune_infos.len(), 1);
        assert_eq!(result.rune_infos["100:2"].mintable, mintable);
        assert_eq!(result.outpoint_runes.len(), 2);
        for held in result.outpoint_runes.values() {
            assert_eq!(held, &[("100:2".to_owned(), 5)]);
        }
        rune.assert_async().await;
        rune.remove_async().await;
    }
    outputs.assert_async().await;
}
