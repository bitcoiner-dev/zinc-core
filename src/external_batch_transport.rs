//! Bounded JSON transport for the external batch WASM boundary. Parsing does
//! not grant signing authority; the original request is revalidated by Core.
use crate::external_batch::ExternalPsbtBatchEntryReturnV1;
use crate::external_signing::ExternalSignerCapabilitiesV2;
use serde::{
    de::{self, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use std::{fmt, marker::PhantomData};

const MAX_CAPABILITIES_BYTES: usize = 64 * 1024;
const MAX_RETURNS_BYTES: usize = 16 * 1024 * 1024 + 4096;

pub(crate) fn capabilities(json: &str) -> Result<ExternalSignerCapabilitiesV2, String> {
    let invalid = || "Invalid signer capabilities".to_string();
    if json.len() > MAX_CAPABILITIES_BYTES {
        return Err(invalid());
    }
    let value: ExternalSignerCapabilitiesV2 = serde_json::from_str(json).map_err(|_| invalid())?;
    if value.signer.is_empty()
        || value.signer.len() > 128
        || value.input_signing_policies.len() > 16
        || value
            .input_signing_policies
            .iter()
            .any(|policy| policy.supported_sighash_types.len() > 16)
    {
        return Err(invalid());
    }
    Ok(value)
}

struct Bounded<T, const N: usize>(Vec<T>);
impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for Bounded<T, N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BoundedVisitor<T, const N: usize>(PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for BoundedVisitor<T, N> {
            type Value = Bounded<T, N>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a bounded array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                if seq.size_hint().is_some_and(|size| size > N) {
                    return Err(de::Error::custom("array limit"));
                }
                let mut values = Vec::with_capacity(N);
                while let Some(value) = seq.next_element()? {
                    if values.len() == N {
                        return Err(de::Error::custom("array limit"));
                    }
                    values.push(value);
                }
                Ok(Bounded(values))
            }
        }
        deserializer.deserialize_seq(BoundedVisitor::<T, N>(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReturnEntry {
    id: String,
    signed_passes: Bounded<String, 8>,
}

pub(crate) fn returns(json: &str) -> Result<Vec<ExternalPsbtBatchEntryReturnV1>, String> {
    let invalid = || "Invalid device batch returns".to_string();
    if json.len() > MAX_RETURNS_BYTES {
        return Err(invalid());
    }
    let entries: Bounded<ReturnEntry, 16> = serde_json::from_str(json).map_err(|_| invalid())?;
    if entries.0.is_empty()
        || entries.0.iter().any(|entry| {
            entry.id.is_empty() || entry.id.len() > 64 || entry.signed_passes.0.is_empty()
        })
    {
        return Err(invalid());
    }
    Ok(entries
        .0
        .into_iter()
        .map(|entry| ExternalPsbtBatchEntryReturnV1 {
            id: entry.id,
            signed_passes: entry.signed_passes.0,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn batch_json_transport_rejects_bounds_duplicates_extra_controls_and_wrong_types() {
        let entry = serde_json::json!({"id":"first","signedPasses":["public-pass"]});
        assert!(returns(&serde_json::json!([entry.clone()]).to_string()).is_ok());
        for value in [
            serde_json::json!([]),
            serde_json::json!(vec![entry.clone(); 17]),
            serde_json::json!([{"id":"first","signedPasses":vec!["pass";9]}]),
            serde_json::json!([{"id":"first","signedPasses":[]}]),
            serde_json::json!([{"id":"first","signedPasses":[1]}]),
            serde_json::json!([{"id":"first","signedPasses":["pass"],"action":"continue"}]),
            serde_json::json!([{"id":"x".repeat(65),"signedPasses":["pass"]}]),
            serde_json::json!({"id":"first","signedPasses":["pass"]}),
        ] {
            assert!(returns(&value.to_string()).is_err());
        }
        assert!(returns(r#"[{"id":"first","id":"second","signedPasses":["pass"]}]"#).is_err());
        assert!(returns(&" ".repeat(MAX_RETURNS_BYTES + 1)).is_err());
    }
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn batch_capability_json_transport_is_bounded_and_keeps_deny_all_semantics() {
        let mut caps = ExternalSignerCapabilitiesV2::deny_all("fixture-adapter");
        let encoded = serde_json::to_string(&caps).unwrap();
        assert_eq!(capabilities(&encoded).unwrap(), caps);
        assert!(capabilities(&" ".repeat(MAX_CAPABILITIES_BYTES + 1)).is_err());
        assert!(capabilities(&encoded.replacen('{', "{\"schemaVersion\":2,", 1)).is_err());
        caps.signer = "x".repeat(129);
        assert!(capabilities(&serde_json::to_string(&caps).unwrap()).is_err());
        for raw in ["null", "[]", "false", r#"{"schemaVersion":2}"#] {
            assert!(capabilities(raw).is_err());
        }
    }
}
