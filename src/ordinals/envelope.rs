//! Inscription envelope parsing for the Ordinal Shield.
//!
//! This follows the rules of the reference indexer, `ord`
//! (`src/inscriptions/envelope.rs`, `RawEnvelope` and `ParsedEnvelope`), so the
//! Shield reports the inscriptions `ord` would index for a leaf script:
//!
//! - The script is read as decoded instructions, never as raw bytes. The bytes
//!   of an envelope header inside a data push are data, not an envelope.
//! - A script that does not decode has no envelopes at all, including any that
//!   came before the undecodable part.
//! - An envelope starts at an empty push (`OP_FALSE`) followed by `OP_IF` and a
//!   push of `ord`, and ends at `OP_ENDIF`.
//! - Between them, data pushes are payload. So are `OP_1NEGATE` and `OP_1` to
//!   `OP_16`, which count as one-byte pushes of `0x81` and `1` to `16`.
//! - Any other opcode discards the envelope, and so does reaching the end of
//!   the script before `OP_ENDIF`.
//! - The payload is key/value pairs up to the first empty push at an even
//!   position; every push after that one is body.
//! - A field that appears more than once keeps its first value
//!   (`Tag::take`). The pointer (tag 2) and delegate (tag 11) are decoded as
//!   `Inscription::pointer` and `InscriptionId::from_value` decode them; a
//!   value they reject carries nothing.
//!
//! Every instruction is consumed at most once and each push is copied at most
//! once, so time and memory are linear in the script length.

use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::{OP_ENDIF, OP_IF, OP_PUSHNUM_1, OP_PUSHNUM_16, OP_PUSHNUM_NEG1};
use bitcoin::script::{Error, Instruction, Instructions};
use bitcoin::{Script, Txid};
use std::iter::Peekable;

const PROTOCOL_ID: &[u8] = b"ord";
/// `ord`'s tag for the content type field.
const CONTENT_TYPE_TAG: &[u8] = &[1];
/// `ord`'s tag for the pointer field: the sat offset, in the transaction's
/// outputs, where the inscription should land.
const POINTER_TAG: &[u8] = &[2];
/// `ord`'s tag for the delegate field: the inscription whose content this
/// one shows.
const DELEGATE_TAG: &[u8] = &[11];
/// What `OP_1NEGATE` pushes, as `ord` records it.
const PUSHNUM_NEG1: &[u8] = &[0x81];
/// What `OP_1` to `OP_16` push.
static PUSHNUMS: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

/// One inscription envelope, reduced to what the Shield reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Envelope {
    /// Raw value of the content type field, when the envelope has one.
    pub content_type: Option<Vec<u8>>,
    /// Concatenated body pushes; `None` when the envelope has no body.
    pub body: Option<Vec<u8>>,
    /// Decoded pointer field. `ord` honours it only when it is below the
    /// transaction's total output value.
    pub pointer: Option<u64>,
    /// Decoded delegate field, as an inscription id (`<txid>i<index>`).
    pub delegate: Option<String>,
}

/// Every envelope `ord` would read from `script`, in script order.
pub(crate) fn parse_envelopes(script: &Script) -> Vec<Envelope> {
    // `ord` drops all of a script's envelopes when the script fails to decode.
    payloads(script)
        .unwrap_or_default()
        .iter()
        .map(|payload| Envelope::from_payload(payload))
        .collect()
}

fn payloads(script: &Script) -> Result<Vec<Vec<&[u8]>>, Error> {
    let mut instructions = script.instructions().peekable();
    let mut found = Vec::new();
    while let Some(instruction) = instructions.next().transpose()? {
        if matches!(instruction, Instruction::PushBytes(push) if push.is_empty()) {
            if let Some(payload) = payload_after_op_false(&mut instructions)? {
                found.push(payload);
            }
        }
    }
    Ok(found)
}

/// Read the rest of an envelope whose leading `OP_FALSE` was just consumed.
///
/// A header that does not match leaves the mismatching instruction in place,
/// as `ord` does, so a second `OP_FALSE` there can start an envelope itself.
fn payload_after_op_false<'a>(
    instructions: &mut Peekable<Instructions<'a>>,
) -> Result<Option<Vec<&'a [u8]>>, Error> {
    if !accept(
        instructions,
        |next| matches!(next, Instruction::Op(op) if *op == OP_IF),
    ) || !accept(
        instructions,
        |next| matches!(next, Instruction::PushBytes(push) if push.as_bytes() == PROTOCOL_ID),
    ) {
        return Ok(None);
    }

    let mut payload = Vec::new();
    loop {
        match instructions.next().transpose()? {
            Some(Instruction::PushBytes(push)) => payload.push(push.as_bytes()),
            Some(Instruction::Op(op)) if op == OP_ENDIF => return Ok(Some(payload)),
            Some(Instruction::Op(op)) if op == OP_PUSHNUM_NEG1 => payload.push(PUSHNUM_NEG1),
            Some(Instruction::Op(op))
                if (OP_PUSHNUM_1.to_u8()..=OP_PUSHNUM_16.to_u8()).contains(&op.to_u8()) =>
            {
                let index = usize::from(op.to_u8() - OP_PUSHNUM_1.to_u8());
                payload.push(&PUSHNUMS[index..=index]);
            }
            // The script ended before OP_ENDIF, or an opcode that is not a
            // push appeared: `ord` discards the envelope in both cases.
            None | Some(Instruction::Op(_)) => return Ok(None),
        }
    }
}

/// Consume the next instruction when it decodes and `wanted` accepts it.
fn accept(
    instructions: &mut Peekable<Instructions<'_>>,
    wanted: impl Fn(&Instruction<'_>) -> bool,
) -> bool {
    let matched = matches!(instructions.peek(), Some(Ok(next)) if wanted(next));
    if matched {
        instructions.next();
    }
    matched
}

impl Envelope {
    fn from_payload(payload: &[&[u8]]) -> Self {
        let body = payload
            .iter()
            .enumerate()
            .position(|(index, push)| index % 2 == 0 && push.is_empty());
        // `ord` takes the first value of a repeated field. A key left without
        // a value is an incomplete field and carries nothing.
        let fields = &payload[..body.unwrap_or(payload.len())];
        let first = |tag: &[u8]| {
            fields.chunks(2).find_map(|field| match field {
                [key, value] if *key == tag => Some(*value),
                _ => None,
            })
        };
        Self {
            content_type: first(CONTENT_TYPE_TAG).map(<[u8]>::to_vec),
            body: body.map(|separator| payload[separator + 1..].concat()),
            pointer: first(POINTER_TAG).and_then(pointer_value),
            delegate: first(DELEGATE_TAG).and_then(inscription_id_value),
        }
    }
}

/// `ord`'s `Inscription::pointer`: little-endian, any length, but every byte
/// past the eighth must be zero.
fn pointer_value(value: &[u8]) -> Option<u64> {
    if value.iter().skip(8).any(|byte| *byte != 0) {
        return None;
    }
    let mut bytes = [0u8; 8];
    for (slot, byte) in bytes.iter_mut().zip(value) {
        *slot = *byte;
    }
    Some(u64::from_le_bytes(bytes))
}

/// `ord`'s `InscriptionId::from_value`: a txid in internal byte order, then
/// an optional little-endian index of up to four bytes. A shorter index may
/// not end in zero; a four-byte one may.
fn inscription_id_value(value: &[u8]) -> Option<String> {
    if value.len() < Txid::LEN || value.len() > Txid::LEN + 4 {
        return None;
    }
    let (txid, index) = value.split_at(Txid::LEN);
    if index.len() != 4 && index.last() == Some(&0) {
        return None;
    }
    let txid = Txid::from_slice(txid).ok()?;
    let mut bytes = [0u8; 4];
    for (slot, byte) in bytes.iter_mut().zip(index) {
        *slot = *byte;
    }
    Some(format!("{txid}i{}", u32::from_le_bytes(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::opcodes::all::{OP_CHECKSIG, OP_DUP, OP_PUSHNUM_2, OP_VERIFY};
    use bitcoin::opcodes::OP_FALSE;
    use bitcoin::script::Builder;
    use bitcoin::{Opcode, ScriptBuf};

    const EMPTY: [u8; 0] = [];
    const NONE: [Envelope; 0] = [];

    /// `OP_FALSE OP_IF "ord"`: the start of every envelope.
    fn header() -> Builder {
        Builder::new()
            .push_opcode(OP_FALSE)
            .push_opcode(OP_IF)
            .push_slice(b"ord")
    }

    fn envelope(content_type: Option<&[u8]>, body: Option<&[u8]>) -> Envelope {
        Envelope {
            content_type: content_type.map(<[u8]>::to_vec),
            body: body.map(<[u8]>::to_vec),
            ..Envelope::default()
        }
    }

    fn raw(prefix: &Builder, tail: &[u8]) -> ScriptBuf {
        let mut bytes = prefix.as_bytes().to_vec();
        bytes.extend_from_slice(tail);
        ScriptBuf::from_bytes(bytes)
    }

    /// Bounds each parse so a regression fails the test instead of stalling it.
    fn parse(script: ScriptBuf) -> Vec<Envelope> {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || sender.send(parse_envelopes(&script)));
        receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("envelope parsing returns promptly")
    }

    #[test]
    fn reads_content_type_and_body() {
        let script = Builder::new()
            .push_slice([7u8; 32])
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_FALSE)
            .push_opcode(OP_IF)
            .push_slice(b"ord")
            .push_slice([1u8])
            .push_slice(b"text/plain")
            .push_slice(EMPTY)
            .push_slice(b"hello ")
            .push_slice(b"world")
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(
            parse(script),
            [envelope(Some(b"text/plain"), Some(b"hello world"))]
        );
    }

    #[test]
    fn pushnum_in_the_tag_position_is_a_tag() {
        // `ord` reads OP_1 as a push of 1, which is the content type tag.
        let script = header()
            .push_opcode(OP_PUSHNUM_1)
            .push_slice(b"text/plain")
            .push_slice(EMPTY)
            .push_slice(b"hi")
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(parse(script), [envelope(Some(b"text/plain"), Some(b"hi"))]);

        // OP_2 is tag 2 (pointer).
        let script = header()
            .push_opcode(OP_PUSHNUM_2)
            .push_slice([0u8])
            .push_slice(EMPTY)
            .push_slice(b"hi")
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(
            parse(script),
            [Envelope {
                pointer: Some(0),
                ..envelope(None, Some(b"hi"))
            }]
        );
    }

    #[test]
    fn pushnum_in_the_tag_value_position_is_the_value() {
        let script = header()
            .push_slice([1u8])
            .push_opcode(OP_PUSHNUM_1)
            .push_slice(EMPTY)
            .push_slice(b"hi")
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(parse(script), [envelope(Some(&[1]), Some(b"hi"))]);

        let script = header()
            .push_slice([1u8])
            .push_opcode(OP_PUSHNUM_NEG1)
            .push_slice(EMPTY)
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(parse(script), [envelope(Some(&[0x81]), Some(b""))]);
    }

    #[test]
    fn pushnum_in_the_body_is_body_data() {
        let script = header()
            .push_slice(EMPTY)
            .push_opcode(OP_PUSHNUM_1)
            .push_slice(b"hi")
            .push_opcode(OP_PUSHNUM_16)
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(parse(script), [envelope(None, Some(&[1, b'h', b'i', 16]))]);
    }

    #[test]
    fn any_other_opcode_discards_the_envelope() {
        for opcode in [OP_DUP, OP_VERIFY, OP_CHECKSIG, OP_IF] {
            let tag = header()
                .push_opcode(opcode)
                .push_slice(b"text/plain")
                .push_slice(EMPTY)
                .push_slice(b"hi")
                .push_opcode(OP_ENDIF)
                .into_script();
            assert_eq!(parse(tag), NONE, "{opcode} in the tag position");

            let value = header()
                .push_slice([1u8])
                .push_opcode(opcode)
                .push_slice(EMPTY)
                .push_slice(b"hi")
                .push_opcode(OP_ENDIF)
                .into_script();
            assert_eq!(parse(value), NONE, "{opcode} in the tag value position");

            let body = header()
                .push_slice(EMPTY)
                .push_opcode(opcode)
                .push_slice(b"hi")
                .push_opcode(OP_ENDIF)
                .into_script();
            assert_eq!(parse(body), NONE, "{opcode} in the body");
        }
    }

    #[test]
    fn every_single_opcode_after_the_header_terminates() {
        for byte in 0..=u8::MAX {
            let opcode = Opcode::from(byte);
            for script in [
                raw(&header(), &[byte]),
                raw(&header(), &[byte, 0x00, 0x68]),
                raw(&header().push_slice([1u8]), &[byte, 0x00, 0x68]),
                raw(&header().push_slice(EMPTY), &[byte, 0x68]),
            ] {
                assert!(parse(script).len() <= 1, "{opcode}");
            }
        }
    }

    #[test]
    fn truncated_pushes_leave_no_envelope() {
        // PUSHDATA1 with no length, PUSHDATA2 and PUSHDATA4 with short
        // lengths, and pushes longer than what is left of the script.
        for tail in [
            &[0x4c][..],
            &[0x4d, 0x01],
            &[0x4e, 0x01, 0x00, 0x00],
            &[0x4b],
            &[0x4c, 0x05, 0xaa],
            &[0x4e, 0xff, 0xff, 0xff, 0xff, 0xaa],
        ] {
            assert_eq!(
                parse(raw(&header(), tail)),
                NONE,
                "tag position {tail:02x?}"
            );
            assert_eq!(
                parse(raw(&header().push_slice([1u8]), tail)),
                NONE,
                "tag value position {tail:02x?}"
            );
            assert_eq!(
                parse(raw(&header().push_slice(EMPTY), tail)),
                NONE,
                "body {tail:02x?}"
            );
        }
    }

    #[test]
    fn an_undecodable_script_loses_its_earlier_envelopes() {
        let complete = header()
            .push_slice([1u8])
            .push_slice(b"text/plain")
            .push_slice(EMPTY)
            .push_slice(b"hi")
            .push_opcode(OP_ENDIF);
        assert_eq!(parse(raw(&complete, &[])).len(), 1);
        assert_eq!(parse(raw(&complete, &[0x01])), NONE);
    }

    #[test]
    fn pushdata4_is_a_push() {
        let script = raw(
            &header().push_slice(EMPTY),
            &[0x4e, 0x02, 0x00, 0x00, 0x00, b'h', b'i', 0x68],
        );
        assert_eq!(parse(script), [envelope(None, Some(b"hi"))]);
    }

    #[test]
    fn the_end_of_the_script_before_endif_discards_the_envelope() {
        let script = header()
            .push_slice([1u8])
            .push_slice(b"text/plain")
            .push_slice(EMPTY)
            .push_slice(b"hi")
            .into_script();
        assert_eq!(parse(script), NONE);
    }

    #[test]
    fn an_envelope_without_a_body_is_still_an_envelope() {
        let script = header()
            .push_slice([1u8])
            .push_slice(b"text/plain")
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(parse(script), [envelope(Some(b"text/plain"), None)]);
        assert_eq!(
            parse(header().push_opcode(OP_ENDIF).into_script()),
            [envelope(None, None)]
        );
    }

    #[test]
    fn the_body_starts_at_the_first_empty_push_in_a_key_position() {
        // The empty push here is the value of tag 1, not the separator.
        let script = header()
            .push_slice([1u8])
            .push_slice(EMPTY)
            .push_slice(EMPTY)
            .push_slice(b"hi")
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(parse(script), [envelope(Some(b""), Some(b"hi"))]);
    }

    #[test]
    fn the_first_content_type_wins_and_a_lone_key_carries_none() {
        let script = header()
            .push_slice([1u8])
            .push_slice(b"text/plain")
            .push_slice([1u8])
            .push_slice(b"image/png")
            .push_slice(EMPTY)
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(parse(script), [envelope(Some(b"text/plain"), Some(b""))]);

        let script = header()
            .push_slice([1u8])
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(parse(script), [envelope(None, None)]);
    }

    #[test]
    fn header_bytes_inside_a_push_are_not_an_envelope() {
        let inner = header()
            .push_slice(EMPTY)
            .push_slice(b"inner")
            .push_opcode(OP_ENDIF)
            .into_script();
        let hidden: &bitcoin::script::PushBytes = inner.as_bytes().try_into().unwrap();
        let script = header()
            .push_slice(EMPTY)
            .push_slice(hidden)
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(parse(script), [envelope(None, Some(inner.as_bytes()))]);
    }

    #[test]
    fn several_envelopes_and_repeated_op_false_are_read_in_order() {
        let script = Builder::new()
            // Not an envelope: OP_FALSE with no OP_IF after it.
            .push_opcode(OP_FALSE)
            // OP_FALSE OP_FALSE OP_IF "ord": the second OP_FALSE starts one.
            .push_opcode(OP_FALSE)
            .push_opcode(OP_IF)
            .push_slice(b"ord")
            .push_slice(EMPTY)
            .push_slice(b"first")
            .push_opcode(OP_ENDIF)
            // Wrong protocol: skipped.
            .push_opcode(OP_FALSE)
            .push_opcode(OP_IF)
            .push_slice(b"xyz")
            .push_opcode(OP_ENDIF)
            .push_opcode(OP_FALSE)
            .push_opcode(OP_IF)
            .push_slice(b"ord")
            .push_slice(EMPTY)
            .push_slice(b"second")
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(
            parse(script),
            [
                envelope(None, Some(b"first")),
                envelope(None, Some(b"second"))
            ]
        );
    }

    #[test]
    fn nested_header_bytes_do_not_multiply_the_output() {
        // Each seven-byte push holds header bytes and a separator as data.
        // Read as instructions, that is one body, copied once.
        const UNIT: [u8; 8] = [0x07, 0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x00];
        let hidden = UNIT.repeat(32_000);
        assert_eq!(parse(ScriptBuf::from_bytes(hidden.clone())), NONE);

        let mut open = header().push_slice(EMPTY).into_bytes();
        open.extend_from_slice(&hidden);
        assert_eq!(parse(ScriptBuf::from_bytes(open.clone())), NONE);

        open.push(OP_ENDIF.to_u8());
        let found = parse(ScriptBuf::from_bytes(open));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].body.as_ref().map(Vec::len), Some(7 * 32_000));
    }

    fn fields(fields: &[(&[u8], &[u8])]) -> Envelope {
        let mut builder = header();
        for (key, value) in fields {
            builder = builder
                .push_slice(<&bitcoin::script::PushBytes>::try_from(*key).unwrap())
                .push_slice(<&bitcoin::script::PushBytes>::try_from(*value).unwrap());
        }
        let mut found = parse(builder.push_opcode(OP_ENDIF).into_script());
        assert_eq!(found.len(), 1);
        found.remove(0)
    }

    #[test]
    fn pointer_is_little_endian_with_zero_padding_past_eight_bytes() {
        assert_eq!(fields(&[(&[2], &[0x22, 0x02])]).pointer, Some(546));
        assert_eq!(fields(&[(&[2], &[])]).pointer, Some(0));
        assert_eq!(
            fields(&[(&[2], &[1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0])]).pointer,
            Some(u64::from_le_bytes([1, 2, 3, 4, 5, 6, 7, 8]))
        );
        assert_eq!(
            fields(&[(&[2], &[1, 2, 3, 4, 5, 6, 7, 8, 0, 1])]).pointer,
            None
        );
    }

    #[test]
    fn the_first_pointer_and_delegate_win() {
        let mut id = [0u8; 32];
        id[0] = 1;
        let found = fields(&[(&[2], &[5]), (&[11], &id), (&[2], &[9]), (&[11], &[7; 32])]);
        assert_eq!(found.pointer, Some(5));
        assert_eq!(
            found.delegate.as_deref(),
            Some("0000000000000000000000000000000000000000000000000000000000000001i0")
        );
    }

    #[test]
    fn delegate_decodes_like_ords_inscription_id() {
        let txid: Vec<u8> = (0u8..32).collect();
        let display = "1f1e1d1c1b1a191817161514131211100f0e0d0c0b0a09080706050403020100";
        let with_index = |index: &[u8]| {
            let mut value = txid.clone();
            value.extend_from_slice(index);
            fields(&[(&[11], &value)]).delegate
        };
        assert_eq!(with_index(&[]), Some(format!("{display}i0")));
        assert_eq!(with_index(&[1]), Some(format!("{display}i1")));
        assert_eq!(with_index(&[1, 2]), Some(format!("{display}i513")));
        // A variable-length index may not end in zero; a four-byte one may.
        assert_eq!(with_index(&[1, 0]), None);
        assert_eq!(with_index(&[1, 0, 0]), None);
        assert_eq!(with_index(&[1, 0, 0, 0]), Some(format!("{display}i1")));
        assert_eq!(with_index(&[1, 0, 0, 0, 0]), None);
        assert_eq!(fields(&[(&[11], &txid[..31])]).delegate, None);
    }

    #[test]
    fn fields_after_the_body_separator_are_body() {
        let script = header()
            .push_slice(EMPTY)
            .push_slice([2u8])
            .push_slice([5u8])
            .push_opcode(OP_ENDIF)
            .into_script();
        assert_eq!(parse(script), [envelope(None, Some(&[2, 5]))]);
    }
}
