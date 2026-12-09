//! Minimal, zero-dependency RFC 6455 WebSocket client transport for Electrum
//! JSON-RPC notifications over `wss://` (and loopback/LAN `ws://`).
//!
//! All reads are cancel-safe so `tokio::select!` keepalive timers never corrupt
//! partial frames. Memory usage is strictly bounded by `MAX_MESSAGE_BYTES`.

use super::{
    protocol::{MAX_MESSAGE_BYTES, REQUEST_TIMEOUT},
    NotificationFailure,
};
use base64::Engine;
use bitcoin::hashes::{sha1, Hash};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    time::timeout,
};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HANDSHAKE_BYTES: usize = 8_192;
const MAX_CONTROL_PAYLOAD: usize = 125;

pub(super) struct WsStream<S> {
    reader: BufReader<S>,
    raw_buf: Vec<u8>,
    fragment_buf: Vec<u8>,
    in_fragment: bool,
    line_buf: Vec<u8>,
    pending_pong: Option<Vec<u8>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    pub async fn handshake(
        socket: S,
        host: &str,
        port: u16,
        tls: bool,
        path: &str,
    ) -> Result<Self, NotificationFailure> {
        let mut reader = BufReader::new(socket);
        let key_bytes: [u8; 16] = rand::random();
        let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
        let expected_accept = compute_accept_key(&key);

        let default_port = if tls { 443 } else { 80 };
        let host_header = if host.contains(':') {
            if port == default_port {
                format!("[{host}]")
            } else {
                format!("[{host}]:{port}")
            }
        } else if port == default_port {
            host.to_owned()
        } else {
            format!("{host}:{port}")
        };
        let target_path = if path.is_empty() { "/" } else { path };
        let request = format!(
            "GET {target_path} HTTP/1.1\r\n\
             Host: {host_header}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );

        timeout(REQUEST_TIMEOUT, async {
            reader.get_mut().write_all(request.as_bytes()).await?;
            reader.get_mut().flush().await
        })
        .await
        .map_err(|_| NotificationFailure::Timeout)?
        .map_err(|_| NotificationFailure::Connection)?;

        let mut header_bytes = Vec::new();
        let header_end = timeout(REQUEST_TIMEOUT, async {
            loop {
                let chunk = reader
                    .fill_buf()
                    .await
                    .map_err(|_| NotificationFailure::Connection)?;
                if chunk.is_empty() {
                    return Err(NotificationFailure::Disconnected);
                }
                let prev_len = header_bytes.len();
                let to_copy = chunk.len().min(MAX_HANDSHAKE_BYTES - prev_len);
                header_bytes.extend_from_slice(&chunk[..to_copy]);
                if let Some(pos) = find_header_end(&header_bytes) {
                    let consumed = pos - prev_len;
                    reader.consume(consumed);
                    header_bytes.truncate(pos);
                    return Ok(pos);
                }
                reader.consume(to_copy);
                if header_bytes.len() >= MAX_HANDSHAKE_BYTES {
                    return Err(NotificationFailure::Protocol);
                }
            }
        })
        .await
        .map_err(|_| NotificationFailure::Timeout)??;

        debug_assert_eq!(header_end, header_bytes.len());
        validate_handshake_response(&header_bytes, &expected_accept)?;

        Ok(Self {
            reader,
            raw_buf: Vec::new(),
            fragment_buf: Vec::new(),
            in_fragment: false,
            line_buf: Vec::new(),
            pending_pong: None,
        })
    }

    pub async fn write_text(&mut self, payload: &[u8]) -> Result<(), NotificationFailure> {
        self.write_frame(0x1, payload).await
    }

    async fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<(), NotificationFailure> {
        if payload.len() > MAX_MESSAGE_BYTES {
            return Err(NotificationFailure::MessageLimit);
        }
        let mask: [u8; 4] = rand::random();
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | (opcode & 0x0f));
        if payload.len() <= 125 {
            frame.push(0x80 | (payload.len() as u8));
        } else if let Ok(len) = u16::try_from(payload.len()) {
            frame.push(0x80 | 0x7e);
            frame.extend_from_slice(&len.to_be_bytes());
        } else {
            frame.push(0x80 | 0x7f);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (idx, byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask[idx & 3]);
        }

        timeout(REQUEST_TIMEOUT, async {
            self.reader.get_mut().write_all(&frame).await?;
            self.reader.get_mut().flush().await
        })
        .await
        .map_err(|_| NotificationFailure::Timeout)?
        .map_err(|_| NotificationFailure::Connection)
    }

    /// Cancel-safe reader returning the next newline-delimited Electrum JSON-RPC
    /// message received over WebSocket frames.
    pub async fn read_message(&mut self) -> Result<Vec<u8>, NotificationFailure> {
        loop {
            if let Some(line) = take_next_line(&mut self.line_buf) {
                return Ok(line);
            }
            if let Some(pong_payload) = self.pending_pong.take() {
                self.write_frame(0xA, &pong_payload).await?;
            }
            match parse_next_frame(&mut self.raw_buf)? {
                FrameOutcome::Incomplete => {
                    let chunk = self
                        .reader
                        .fill_buf()
                        .await
                        .map_err(|_| NotificationFailure::Connection)?;
                    if chunk.is_empty() {
                        return Err(NotificationFailure::Disconnected);
                    }
                    let max_raw = MAX_MESSAGE_BYTES + 16;
                    if self.raw_buf.len() >= max_raw {
                        return Err(NotificationFailure::MessageLimit);
                    }
                    let take = chunk.len().min(max_raw - self.raw_buf.len());
                    self.raw_buf.extend_from_slice(&chunk[..take]);
                    self.reader.consume(take);
                }
                FrameOutcome::Frame(frame) => {
                    self.handle_frame(frame)?;
                }
            }
        }
    }

    fn handle_frame(&mut self, frame: ParsedFrame) -> Result<(), NotificationFailure> {
        match frame.opcode {
            0x8 => Err(NotificationFailure::Disconnected),
            0x9 => {
                self.pending_pong = Some(frame.payload);
                Ok(())
            }
            0xA => Ok(()),
            0x0..=0x2 => {
                if frame.opcode == 0x0 {
                    if !self.in_fragment {
                        return Err(NotificationFailure::Protocol);
                    }
                } else if self.in_fragment {
                    return Err(NotificationFailure::Protocol);
                }
                if self.fragment_buf.len() + frame.payload.len() > MAX_MESSAGE_BYTES {
                    return Err(NotificationFailure::MessageLimit);
                }
                self.fragment_buf.extend_from_slice(&frame.payload);
                if frame.fin {
                    self.in_fragment = false;
                    let message = std::mem::take(&mut self.fragment_buf);
                    if self.line_buf.len() + message.len() + 1 > MAX_MESSAGE_BYTES {
                        return Err(NotificationFailure::MessageLimit);
                    }
                    if !message.is_empty() {
                        let ends_with_newline = message.ends_with(b"\n");
                        self.line_buf.extend_from_slice(&message);
                        if !ends_with_newline {
                            self.line_buf.push(b'\n');
                        }
                    }
                } else {
                    self.in_fragment = true;
                }
                Ok(())
            }
            _ => Err(NotificationFailure::Protocol),
        }
    }
}

struct ParsedFrame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

enum FrameOutcome {
    Incomplete,
    Frame(ParsedFrame),
}

fn parse_next_frame(buf: &mut Vec<u8>) -> Result<FrameOutcome, NotificationFailure> {
    if buf.len() < 2 {
        return Ok(FrameOutcome::Incomplete);
    }
    let first = buf[0];
    let second = buf[1];
    let fin = (first & 0x80) != 0;
    let rsv = first & 0x70;
    let opcode = first & 0x0f;
    let masked = (second & 0x80) != 0;
    if rsv != 0 || masked {
        return Err(NotificationFailure::Protocol);
    }

    let is_control = (opcode & 0x08) != 0;
    let len_code = second & 0x7f;
    let (header_len, payload_len) = match len_code {
        0..=125 => (2usize, usize::from(len_code)),
        126 => {
            if buf.len() < 4 {
                return Ok(FrameOutcome::Incomplete);
            }
            let len = u16::from_be_bytes([buf[2], buf[3]]);
            (4usize, usize::from(len))
        }
        127 => {
            if buf.len() < 10 {
                return Ok(FrameOutcome::Incomplete);
            }
            let raw = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if (raw >> 63) != 0 {
                return Err(NotificationFailure::Protocol);
            }
            let len = usize::try_from(raw).map_err(|_| NotificationFailure::MessageLimit)?;
            (10usize, len)
        }
        _ => unreachable!(),
    };

    if is_control && (!fin || payload_len > MAX_CONTROL_PAYLOAD) {
        return Err(NotificationFailure::Protocol);
    }
    if payload_len > MAX_MESSAGE_BYTES {
        return Err(NotificationFailure::MessageLimit);
    }

    let total_len = header_len + payload_len;
    if buf.len() < total_len {
        return Ok(FrameOutcome::Incomplete);
    }

    let payload = buf[header_len..total_len].to_vec();
    buf.drain(..total_len);
    Ok(FrameOutcome::Frame(ParsedFrame {
        fin,
        opcode,
        payload,
    }))
}

fn take_next_line(line_buf: &mut Vec<u8>) -> Option<Vec<u8>> {
    while let Some(pos) = line_buf.iter().position(|b| *b == b'\n') {
        let mut line: Vec<u8> = line_buf.drain(..=pos).collect();
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if line.len() > MAX_MESSAGE_BYTES {
            line.truncate(MAX_MESSAGE_BYTES);
        }
        return Some(line);
    }
    None
}

pub(super) fn compute_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1::Hash::hash(&input);
    base64::engine::general_purpose::STANDARD.encode(digest.as_byte_array())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn validate_handshake_response(
    raw: &[u8],
    expected_accept: &str,
) -> Result<(), NotificationFailure> {
    let text = std::str::from_utf8(raw).map_err(|_| NotificationFailure::Protocol)?;
    let mut lines = text.split("\r\n");
    let status = lines.next().ok_or(NotificationFailure::Protocol)?;
    let mut status_parts = status.split_whitespace();
    let version = status_parts.next().ok_or(NotificationFailure::Protocol)?;
    let code = status_parts.next().ok_or(NotificationFailure::Protocol)?;
    if !version.eq_ignore_ascii_case("HTTP/1.1") || code != "101" {
        return Err(NotificationFailure::Protocol);
    }

    let mut has_upgrade = false;
    let mut has_connection = false;
    let mut accept_ok = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("upgrade") && value.eq_ignore_ascii_case("websocket") {
            has_upgrade = true;
        } else if name.eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
        {
            has_connection = true;
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") && value == expected_accept {
            accept_ok = true;
        }
    }

    if has_upgrade && has_connection && accept_ok {
        Ok(())
    } else {
        Err(NotificationFailure::Protocol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key_matches_spec_vector() {
        // RFC 6455 Section 1.3 test vector.
        assert_eq!(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn rejects_invalid_handshake_responses() {
        let ok_accept = compute_accept_key("dGhlIHNhbXBsZSBub25jZQ==");
        let valid = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {ok_accept}\r\n\r\n"
        );
        assert!(validate_handshake_response(valid.as_bytes(), &ok_accept).is_ok());

        let wrong_code = valid.replace("101", "200");
        assert_eq!(
            validate_handshake_response(wrong_code.as_bytes(), &ok_accept),
            Err(NotificationFailure::Protocol)
        );
        let wrong_accept = valid.replace(&ok_accept, "invalid=");
        assert_eq!(
            validate_handshake_response(wrong_accept.as_bytes(), &ok_accept),
            Err(NotificationFailure::Protocol)
        );
    }

    #[test]
    fn rejects_masked_or_oversized_server_frames() {
        // Server-to-client frame with MASK=1 is a protocol error per RFC 6455 §5.1.
        let mut masked = vec![0x81, 0x82, 0, 0, 0, 0, b'h', b'i'];
        assert_eq!(
            parse_next_frame(&mut masked).err(),
            Some(NotificationFailure::Protocol)
        );

        // Oversized 64-bit length frame is rejected immediately before allocating.
        let mut oversized = vec![0x81, 127, 0, 0, 0, 0, 0, 1, 0, 1];
        assert_eq!(
            parse_next_frame(&mut oversized).err(),
            Some(NotificationFailure::MessageLimit)
        );
    }
}
