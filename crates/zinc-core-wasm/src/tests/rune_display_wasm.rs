use wasm_bindgen::JsValue;
use wasm_bindgen_test::wasm_bindgen_test;

#[wasm_bindgen_test]
fn test_wasm_rune_balances_keep_plain_objects_and_resolved_null_parents() {
    use crate::ordinals::types::{RuneBalance, RuneInfo};
    use wasm_bindgen::JsCast;
    let wallet = crate::ZincWasmWallet::new(
        "regtest",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        Some("unified".into()), None, Some(0), None, None,
        None,
    ).unwrap();
    {
        let mut inner = wallet.inner.try_borrow_mut().unwrap();
        let chain_gen = inner.chain_state_generation();
        inner
            .apply_verified_ordinals_update(
                Vec::new(),
                std::collections::HashSet::new(),
                vec![
                    RuneBalance {
                        rune: "TEST•RUNE".into(),
                        amount: "17".into(),
                        divisibility: Some(0),
                        symbol: None,
                        id: Some("100:2".into()),
                    },
                    RuneBalance {
                        rune: "UNKNOWN".into(),
                        amount: "3".into(),
                        divisibility: Some(0),
                        symbol: None,
                        id: None,
                    },
                ],
                std::collections::HashSet::new(),
                chain_gen,
            )
            .unwrap();
        inner.cache_rune_infos([RuneInfo {
            id: "100:2".into(),
            spaced_rune: "TEST•RUNE".into(),
            divisibility: 0,
            symbol: None,
            parent: None,
            terms_amount: None,
            terms_cap: None,
            mintable: true,
        }]);
    }
    let value = wallet.get_rune_balances().unwrap();
    assert!(js_sys::Array::is_array(&value));
    let rows = js_sys::Array::from(&value);
    assert_eq!(rows.length(), 2);
    let known = rows.get(0);
    assert!(!known.is_instance_of::<js_sys::Map>());
    assert_eq!(
        js_sys::Object::get_prototype_of(known.unchecked_ref::<js_sys::Object>()),
        js_sys::Object::get_prototype_of(&js_sys::Object::new())
    );
    let field =
        |row: &JsValue, key: &str| js_sys::Reflect::get(row, &JsValue::from_str(key)).unwrap();
    assert_eq!(
        field(&known, "rune").as_string().as_deref(),
        Some("TEST•RUNE")
    );
    assert_eq!(field(&known, "amount").as_string().as_deref(), Some("17"));
    assert!(field(&known, "parent").is_null());
    assert_eq!(field(&known, "parentResolved").as_bool(), Some(true));
    let unknown = rows.get(1);
    assert!(!unknown.is_instance_of::<js_sys::Map>());
    assert!(!js_sys::Reflect::has(&unknown, &JsValue::from_str("parent")).unwrap());
    assert!(!js_sys::Reflect::has(&unknown, &JsValue::from_str("parentResolved")).unwrap());
}
