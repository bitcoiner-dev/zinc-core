//! Fixed-transaction BIP370 encoding for private device transport only.
//! Public dapp PSBT support stays v0. No constructor, mutable transaction or
//! per-input locktime negotiation is accepted on the returned device path.
use bitcoin::{consensus, Psbt};
use std::collections::BTreeMap;

type Map = BTreeMap<Vec<u8>, Vec<u8>>;
const LIMIT: usize = 4 * 1024 * 1024;
fn invalid() -> String {
    "Unqualified or modified device PSBT encoding".into()
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn bytes(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self.offset.checked_add(length).ok_or_else(invalid)?;
        let result = self.bytes.get(self.offset..end).ok_or_else(invalid)?;
        self.offset = end;
        Ok(result)
    }
    fn size(&mut self) -> Result<usize, String> {
        let tag = self.bytes(1)?[0];
        let number = match tag {
            0..=252 => u64::from(tag),
            253 => {
                let n = u16::from_le_bytes(self.bytes(2)?.try_into().map_err(|_| invalid())?);
                if n < 253 {
                    return Err(invalid());
                }
                u64::from(n)
            }
            254 => {
                let n = u32::from_le_bytes(self.bytes(4)?.try_into().map_err(|_| invalid())?);
                if n <= 0xffff {
                    return Err(invalid());
                }
                u64::from(n)
            }
            _ => {
                let n = u64::from_le_bytes(self.bytes(8)?.try_into().map_err(|_| invalid())?);
                if n <= 0xffff_ffff {
                    return Err(invalid());
                }
                n
            }
        };
        usize::try_from(number).map_err(|_| invalid())
    }
    fn map(&mut self) -> Result<Map, String> {
        let mut map = Map::new();
        loop {
            let key_length = self.size()?;
            if key_length == 0 {
                return Ok(map);
            }
            let key = self.bytes(key_length)?.to_vec();
            let value_length = self.size()?;
            let value = self.bytes(value_length)?.to_vec();
            if map.insert(key, value).is_some() {
                return Err(invalid());
            }
        }
    }
    fn finish(self) -> Result<(), String> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}
fn reader(bytes: &[u8]) -> Result<Reader<'_>, String> {
    if bytes.len() > LIMIT || !bytes.starts_with(b"psbt\xff") {
        return Err(invalid());
    }
    Ok(Reader { bytes, offset: 5 })
}
fn size(out: &mut Vec<u8>, n: usize) {
    let n = n as u64;
    if n < 253 {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(253);
        out.extend((n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(254);
        out.extend((n as u32).to_le_bytes());
    } else {
        out.push(255);
        out.extend(n.to_le_bytes());
    }
}
fn write_map(out: &mut Vec<u8>, map: Map) {
    for (key, value) in map {
        size(out, key.len());
        out.extend(key);
        size(out, value.len());
        out.extend(value);
    }
    out.push(0);
}
fn field(map: &mut Map, key: u8) -> Result<Vec<u8>, String> {
    map.remove(&vec![key]).ok_or_else(invalid)
}
fn number(bytes: &[u8]) -> Result<usize, String> {
    let mut r = Reader { bytes, offset: 0 };
    let n = r.size()?;
    r.finish()?;
    Ok(n)
}
fn u32_value(bytes: &[u8]) -> Result<u32, String> {
    Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| invalid())?))
}
fn optional_u32(map: &mut Map, key: u8, default: u32) -> Result<u32, String> {
    map.remove(&vec![key])
        .map_or(Ok(default), |bytes| u32_value(&bytes))
}
fn check_namespace(map: &Map, reserved: &[u8], forbid: bool) -> Result<(), String> {
    if map
        .keys()
        .any(|key| reserved.contains(&key[0]) && (forbid || key.len() != 1))
    {
        Err(invalid())
    } else {
        Ok(())
    }
}

fn transaction_flags(psbt: &Psbt) -> u8 {
    // Constructors cannot modify either side. Retain any declared/structured
    // SINGLE pairing constraint, including existing foreign seller signatures.
    let tap_single = |signature: &bitcoin::taproot::Signature| {
        matches!(
            signature.sighash_type,
            bitcoin::TapSighashType::Single | bitcoin::TapSighashType::SinglePlusAnyoneCanPay
        )
    };
    let single = psbt.inputs.iter().any(|input| {
        input
            .sighash_type
            .is_some_and(|mode| mode.to_u32() & 0x1f == 3)
            || input.tap_key_sig.as_ref().is_some_and(tap_single)
            || input.tap_script_sigs.values().any(tap_single)
            || input.partial_sigs.values().any(|signature| {
                matches!(
                    signature.sighash_type,
                    bitcoin::EcdsaSighashType::Single
                        | bitcoin::EcdsaSighashType::SinglePlusAnyoneCanPay
                )
            })
    });
    if single {
        4
    } else {
        0
    }
}

pub(crate) fn encode(psbt: &Psbt) -> Result<Vec<u8>, String> {
    if psbt.version != 0 {
        return Err(invalid());
    }
    let bytes = psbt.serialize();
    let mut r = reader(&bytes)?;
    let mut global = r.map()?;
    check_namespace(&global, &[2, 3, 4, 5, 6, 0xfb], true)?;
    if field(&mut global, 0)? != consensus::serialize(&psbt.unsigned_tx) {
        return Err(invalid());
    }
    global.insert(vec![0xfb], 2u32.to_le_bytes().to_vec());
    global.insert(vec![2], psbt.unsigned_tx.version.0.to_le_bytes().to_vec());
    global.insert(
        vec![3],
        psbt.unsigned_tx
            .lock_time
            .to_consensus_u32()
            .to_le_bytes()
            .to_vec(),
    );
    let mut count = Vec::new();
    size(&mut count, psbt.inputs.len());
    global.insert(vec![4], count);
    let mut count = Vec::new();
    size(&mut count, psbt.outputs.len());
    global.insert(vec![5], count);
    global.insert(vec![6], vec![transaction_flags(psbt)]);
    let mut out = b"psbt\xff".to_vec();
    write_map(&mut out, global);
    for input in &psbt.unsigned_tx.input {
        let mut map = r.map()?;
        check_namespace(&map, &[0x0e, 0x0f, 0x10, 0x11, 0x12], true)?;
        map.insert(
            vec![0x0e],
            consensus::serialize(&input.previous_output.txid),
        );
        map.insert(
            vec![0x0f],
            input.previous_output.vout.to_le_bytes().to_vec(),
        );
        map.insert(
            vec![0x10],
            input.sequence.to_consensus_u32().to_le_bytes().to_vec(),
        );
        write_map(&mut out, map);
    }
    for output in &psbt.unsigned_tx.output {
        if output.value.to_sat() > i64::MAX as u64 {
            return Err(invalid());
        }
        let mut map = r.map()?;
        check_namespace(&map, &[3, 4], true)?;
        map.insert(vec![3], output.value.to_sat().to_le_bytes().to_vec());
        map.insert(vec![4], output.script_pubkey.as_bytes().to_vec());
        write_map(&mut out, map);
    }
    r.finish()?;
    if out.len() > LIMIT {
        return Err(invalid());
    }
    Ok(out)
}

pub(crate) fn decode_return(bytes: &[u8], expected: &Psbt) -> Result<Psbt, String> {
    if bytes.len() > LIMIT {
        return Err(invalid());
    }
    if let Ok(psbt) = Psbt::deserialize(bytes) {
        return Ok(psbt);
    }
    let mut r = reader(bytes)?;
    let mut global = r.map()?;
    check_namespace(&global, &[0], true)?;
    check_namespace(&global, &[2, 3, 4, 5, 6, 0xfb], false)?;
    if u32_value(&field(&mut global, 0xfb)?)? != 2
        || field(&mut global, 2)? != expected.unsigned_tx.version.0.to_le_bytes()
        || optional_u32(&mut global, 3, 0)? != expected.unsigned_tx.lock_time.to_consensus_u32()
        || number(&field(&mut global, 4)?)? != expected.inputs.len()
        || number(&field(&mut global, 5)?)? != expected.outputs.len()
        || global.remove(&vec![6]).unwrap_or_else(|| vec![0]) != [transaction_flags(expected)]
    {
        return Err(invalid());
    }
    // Every returned transaction field is checked before the normalized v0
    // object can reach metadata or signature verification.
    global.insert(vec![0], consensus::serialize(&expected.unsigned_tx));
    let mut out = b"psbt\xff".to_vec();
    write_map(&mut out, global);
    for input in &expected.unsigned_tx.input {
        let mut map = r.map()?;
        check_namespace(&map, &[0x0e, 0x0f, 0x10], false)?;
        check_namespace(&map, &[0x11, 0x12], true)?;
        if field(&mut map, 0x0e)? != consensus::serialize(&input.previous_output.txid)
            || u32_value(&field(&mut map, 0x0f)?)? != input.previous_output.vout
            || optional_u32(&mut map, 0x10, u32::MAX)? != input.sequence.to_consensus_u32()
        {
            return Err(invalid());
        }
        write_map(&mut out, map);
    }
    for output in &expected.unsigned_tx.output {
        if output.value.to_sat() > i64::MAX as u64 {
            return Err(invalid());
        }
        let mut map = r.map()?;
        check_namespace(&map, &[3, 4], false)?;
        if field(&mut map, 3)? != output.value.to_sat().to_le_bytes()
            || field(&mut map, 4)? != output.script_pubkey.as_bytes()
        {
            return Err(invalid());
        }
        write_map(&mut out, map);
    }
    r.finish()?;
    Psbt::deserialize(&out).map_err(|_| invalid())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    fn fixture() -> Psbt {
        let value: serde_json::Value = serde_json::from_str(include_str!(
            "../test-vectors/external-device-passes-v1.json"
        ))
        .unwrap();
        Psbt::deserialize(
            &STANDARD
                .decode(value["signedPasses"][1].as_str().unwrap())
                .unwrap(),
        )
        .unwrap()
    }
    fn parts(bytes: &[u8], psbt: &Psbt) -> (Map, Vec<Map>, Vec<Map>) {
        let mut r = reader(bytes).unwrap();
        let g = r.map().unwrap();
        let inputs = (0..psbt.inputs.len()).map(|_| r.map().unwrap()).collect();
        let outputs = (0..psbt.outputs.len()).map(|_| r.map().unwrap()).collect();
        r.finish().unwrap();
        (g, inputs, outputs)
    }
    fn pack(g: Map, inputs: Vec<Map>, outputs: Vec<Map>) -> Vec<u8> {
        let mut out = b"psbt\xff".to_vec();
        write_map(&mut out, g);
        for map in inputs.into_iter().chain(outputs) {
            write_map(&mut out, map);
        }
        out
    }
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn device_v2_roundtrip_preserves_taproot_signatures_and_opaque_metadata() {
        let mut psbt = fixture();
        psbt.unknown.insert(
            bitcoin::psbt::raw::Key {
                type_value: 0x70,
                key: vec![9; 253],
            },
            vec![8; 65536],
        );
        psbt.inputs[0].unknown.insert(
            bitcoin::psbt::raw::Key {
                type_value: 0x70,
                key: vec![1],
            },
            vec![2],
        );
        psbt.outputs[0].unknown.insert(
            bitcoin::psbt::raw::Key {
                type_value: 0x70,
                key: vec![3],
            },
            vec![4],
        );
        let bytes = encode(&psbt).unwrap();
        assert_eq!(decode_return(&bytes, &psbt).unwrap(), psbt);
        assert_eq!(decode_return(&psbt.serialize(), &psbt).unwrap(), psbt);
        let (mut g, inputs, outputs) = parts(&bytes, &psbt);
        g.remove(&vec![3]);
        g.remove(&vec![6]);
        assert_eq!(
            decode_return(&pack(g, inputs, outputs), &psbt).unwrap(),
            psbt
        );
    }
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn device_v2_refuses_changed_transaction_fields_and_unqualified_constraints() {
        let psbt = fixture();
        let bytes = encode(&psbt).unwrap();
        for mutation in 0..20 {
            let (mut g, mut inputs, mut outputs) = parts(&bytes, &psbt);
            match mutation {
                0 => {
                    g.insert(vec![0], consensus::serialize(&psbt.unsigned_tx));
                }
                1 => {
                    g.insert(vec![0xfb], 3u32.to_le_bytes().to_vec());
                }
                2 => {
                    g.remove(&vec![0xfb]);
                }
                3 => {
                    g.remove(&vec![2]);
                }
                4 => {
                    g.remove(&vec![4]);
                }
                5 => {
                    g.remove(&vec![5]);
                }
                6 => {
                    g.insert(vec![2], 1i32.to_le_bytes().to_vec());
                }
                7 => {
                    g.insert(vec![3], 1u32.to_le_bytes().to_vec());
                }
                8 => {
                    g.insert(vec![4], vec![0]);
                }
                9 => {
                    g.insert(vec![6], vec![1]);
                }
                10 => {
                    g.insert(vec![2, 1], vec![2, 0, 0, 0]);
                }
                11 => {
                    g.insert(vec![4], vec![253, 2, 0]);
                }
                12 => {
                    inputs[0].insert(vec![0x0e], vec![9; 32]);
                }
                13 => {
                    inputs[0].insert(vec![0x0f], 3u32.to_le_bytes().to_vec());
                }
                14 => {
                    inputs[0].insert(vec![0x10], 1u32.to_le_bytes().to_vec());
                }
                15 => {
                    inputs[0].insert(vec![0x11], 500_000_000u32.to_le_bytes().to_vec());
                }
                16 => {
                    inputs[0].insert(vec![0x12], 1u32.to_le_bytes().to_vec());
                }
                17 => {
                    outputs[0].insert(vec![3], 1u64.to_le_bytes().to_vec());
                }
                18 => {
                    outputs[0].insert(vec![4], vec![0x51]);
                }
                _ => {
                    inputs[0].insert(vec![0x0f], vec![0, 0, 0]);
                }
            }
            assert!(
                decode_return(&pack(g, inputs, outputs), &psbt).is_err(),
                "mutation {mutation}"
            );
        }
    }
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn device_v2_refuses_duplicates_truncation_trailing_bytes_and_resource_abuse() {
        let psbt = fixture();
        let bytes = encode(&psbt).unwrap();
        for end in 0..bytes.len() {
            assert!(
                decode_return(&bytes[..end], &psbt).is_err(),
                "truncation {end}"
            );
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_return(&trailing, &psbt).is_err());
        let mut duplicate = b"psbt\xff\x01\xfb\x04\x02\0\0\0".to_vec();
        duplicate.extend_from_slice(&bytes[5..]);
        assert!(decode_return(&duplicate, &psbt).is_err());
        let mut nonminimal = b"psbt\xff\xfd\x01\x00".to_vec();
        nonminimal.extend_from_slice(&bytes[6..]);
        assert!(decode_return(&nonminimal, &psbt).is_err());
        assert!(decode_return(&vec![0; LIMIT + 1], &psbt).is_err());
    }
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn device_v2_encoder_refuses_reserved_unknown_fields_instead_of_overwriting_them() {
        for location in 0..3 {
            let mut psbt = fixture();
            let (map, code) = match location {
                0 => (&mut psbt.unknown, 2),
                1 => (&mut psbt.inputs[0].unknown, 0x0e),
                _ => (&mut psbt.outputs[0].unknown, 4),
            };
            map.insert(
                bitcoin::psbt::raw::Key {
                    type_value: code,
                    key: Vec::new(),
                },
                vec![9],
            );
            assert!(encode(&psbt).is_err());
        }
    }

    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn device_v2_retains_known_single_pairing_without_allowing_transaction_edits() {
        let mut psbt = fixture();
        psbt.inputs[0].sighash_type = Some(bitcoin::TapSighashType::SinglePlusAnyoneCanPay.into());
        let bytes = encode(&psbt).unwrap();
        assert_eq!(decode_return(&bytes, &psbt).unwrap(), psbt);
        let (global, inputs, outputs) = parts(&bytes, &psbt);
        assert_eq!(global.get(&vec![6]), Some(&vec![4]));
        for flags in [None, Some(vec![0]), Some(vec![5]), Some(vec![7])] {
            let mut changed = global.clone();
            if let Some(flags) = flags {
                changed.insert(vec![6], flags);
            } else {
                changed.remove(&vec![6]);
            }
            assert!(decode_return(&pack(changed, inputs.clone(), outputs.clone()), &psbt).is_err());
        }
    }
}
