//! Pure-Rust RFC 6455 WebSocket client over loopback TCP.
//!
//! Zero external dependencies: includes a self-contained RFC 3174 SHA-1 and
//! RFC 4648 Base64 implementation solely for the `Sec-WebSocket-Accept` handshake.

use std::collections::VecDeque;
use std::io::Read;
use std::net::TcpStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use appsnap_core::CollectorError;

use crate::endpoint::{CdpEndpoint, EndpointScheme};
use crate::http::{
    connect_endpoint, is_timeout_error, parse_status_code, read_until_header_end, remaining_until,
    write_all_until,
};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HANDSHAKE_HEADER_BYTES: usize = 32 * 1024;
const MAX_CONTROL_PAYLOAD_BYTES: usize = 125;

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Decoded WebSocket application message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsMessage {
    Text(String),
    Binary(Vec<u8>),
}

/// Pure-Rust RFC 6455 client WebSocket stream.
pub struct WsStream {
    stream: TcpStream,
    read_buf: VecDeque<u8>,
    max_frame_bytes: usize,
    mask_state: u64,
}

impl WsStream {
    /// Connects and performs an RFC 6455 WebSocket handshake with `endpoint`.
    pub fn connect(
        endpoint: &CdpEndpoint,
        deadline: Instant,
        timeout_ms: u64,
        max_frame_bytes: usize,
        allow_remote: bool,
    ) -> Result<Self, CollectorError> {
        if endpoint.scheme != EndpointScheme::Ws {
            return Err(CollectorError::Protocol(format!(
                "expected ws:// endpoint for WebSocket connect, got `{}`",
                endpoint.to_url()
            )));
        }

        let mut stream = connect_endpoint(endpoint, deadline, timeout_ms, allow_remote)?;

        let mut seed = next_entropy_u64();
        let mut key_bytes = [0u8; 16];
        for chunk in key_bytes.chunks_exact_mut(8) {
            seed = splitmix64(seed);
            chunk.copy_from_slice(&seed.to_le_bytes());
        }
        let ws_key = base64_encode(&key_bytes);
        let expected_accept = compute_accept_key(&ws_key);

        let handshake = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\r\n",
            endpoint.path,
            endpoint.host_header(),
            ws_key
        );
        write_all_until(&mut stream, handshake.as_bytes(), deadline, timeout_ms)?;

        let (header_bytes, leftover) = read_until_header_end(
            &mut stream,
            deadline,
            timeout_ms,
            MAX_HANDSHAKE_HEADER_BYTES,
        )?;
        let header_text = std::str::from_utf8(&header_bytes).map_err(|_| {
            CollectorError::Protocol("WebSocket handshake headers are not valid UTF-8".to_string())
        })?;

        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().ok_or_else(|| {
            CollectorError::Protocol("empty WebSocket handshake response".to_string())
        })?;
        let status_code = parse_status_code(status_line)?;
        if status_code != 101 {
            return Err(CollectorError::Protocol(format!(
                "WebSocket upgrade rejected with HTTP {status_code} (`{}`)",
                endpoint.to_url()
            )));
        }

        let mut got_upgrade = false;
        let mut got_connection = false;
        let mut got_accept: Option<String> = None;

        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                let name_trim = name.trim();
                let val_trim = value.trim();
                if name_trim.eq_ignore_ascii_case("upgrade")
                    && val_trim.eq_ignore_ascii_case("websocket")
                {
                    got_upgrade = true;
                } else if name_trim.eq_ignore_ascii_case("connection")
                    && val_trim
                        .split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                {
                    got_connection = true;
                } else if name_trim.eq_ignore_ascii_case("sec-websocket-accept") {
                    got_accept = Some(val_trim.to_string());
                }
            }
        }

        if !got_upgrade || !got_connection {
            return Err(CollectorError::Protocol(
                "WebSocket handshake missing Upgrade/Connection headers".to_string(),
            ));
        }
        if got_accept.as_deref() != Some(expected_accept.as_str()) {
            return Err(CollectorError::Protocol(
                "WebSocket handshake Sec-WebSocket-Accept mismatch".to_string(),
            ));
        }

        Ok(Self {
            stream,
            read_buf: VecDeque::from(leftover),
            max_frame_bytes,
            mask_state: splitmix64(seed),
        })
    }

    /// Sends a masked RFC 6455 text frame.
    pub fn send_text(
        &mut self,
        text: &str,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<(), CollectorError> {
        let bytes = text.as_bytes();
        if bytes.len() > self.max_frame_bytes {
            return Err(CollectorError::Protocol(format!(
                "outgoing WebSocket frame ({} bytes) exceeds max frame limit ({} bytes)",
                bytes.len(),
                self.max_frame_bytes
            )));
        }
        self.send_frame(0x1, bytes, deadline, timeout_ms)
    }

    /// Sends a polite RFC 6455 close frame (best-effort).
    pub fn send_close(&mut self, deadline: Instant, timeout_ms: u64) {
        let _ = self.send_frame(0x8, &1000u16.to_be_bytes(), deadline, timeout_ms);
    }

    /// Reads the next complete Text or Binary message, handling fragmentation and
    /// Ping/Pong/Close control frames automatically.
    pub fn read_message(
        &mut self,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<WsMessage, CollectorError> {
        let mut fragmented_opcode: Option<u8> = None;
        let mut assembled: Vec<u8> = Vec::new();

        loop {
            let (fin, rsv, opcode, payload) = self.read_raw_frame(deadline, timeout_ms)?;
            if rsv != 0 {
                return Err(CollectorError::Protocol(format!(
                    "unexpected WebSocket RSV bits: {rsv:#x}"
                )));
            }

            match opcode {
                // Control frames (Close, Ping, Pong) may be interleaved in fragmented messages.
                0x8 => {
                    if !fin || payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
                        return Err(CollectorError::Protocol(
                            "invalid fragmented or oversized WebSocket Close frame".to_string(),
                        ));
                    }
                    // Close frame: echo close best-effort and return connection error.
                    let _ = self.send_frame(0x8, &[], deadline, timeout_ms);
                    return Err(CollectorError::Connection(
                        "CDP WebSocket closed by remote peer".to_string(),
                    ));
                }
                0x9 => {
                    // Ping -> reply with Pong carrying identical payload.
                    if !fin || payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
                        return Err(CollectorError::Protocol(
                            "invalid fragmented or oversized WebSocket Ping frame".to_string(),
                        ));
                    }
                    self.send_frame(0xA, &payload, deadline, timeout_ms)?;
                }
                0xA => {
                    // Pong -> ignore after validating RFC 6455 constraints.
                    if !fin || payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
                        return Err(CollectorError::Protocol(
                            "invalid fragmented or oversized WebSocket Pong frame".to_string(),
                        ));
                    }
                }
                // Data frames
                0x1 | 0x2 => {
                    if fragmented_opcode.is_some() {
                        return Err(CollectorError::Protocol(
                            "received new data frame while fragmented WebSocket message was in progress"
                                .to_string(),
                        ));
                    }
                    if fin {
                        return decode_data_message(opcode, payload);
                    }
                    fragmented_opcode = Some(opcode);
                    assembled = payload;
                }
                0x0 => {
                    let Some(initial_op) = fragmented_opcode else {
                        return Err(CollectorError::Protocol(
                            "received unexpected WebSocket continuation frame".to_string(),
                        ));
                    };
                    if assembled.len().saturating_add(payload.len()) > self.max_frame_bytes {
                        return Err(CollectorError::Protocol(format!(
                            "reassembled WebSocket message exceeds max frame limit ({} bytes)",
                            self.max_frame_bytes
                        )));
                    }
                    assembled.extend_from_slice(&payload);
                    if fin {
                        return decode_data_message(initial_op, assembled);
                    }
                }
                other => {
                    return Err(CollectorError::Protocol(format!(
                        "unsupported WebSocket opcode {other:#x}"
                    )));
                }
            }
        }
    }

    fn send_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<(), CollectorError> {
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0F));

        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }

        self.mask_state = splitmix64(self.mask_state);
        let mask_key = (self.mask_state as u32).to_be_bytes();
        frame.extend_from_slice(&mask_key);

        for (idx, &byte) in payload.iter().enumerate() {
            frame.push(byte ^ mask_key[idx & 3]);
        }

        write_all_until(&mut self.stream, &frame, deadline, timeout_ms)
    }

    fn read_raw_frame(
        &mut self,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<(bool, u8, u8, Vec<u8>), CollectorError> {
        let mut hdr = [0u8; 2];
        self.read_exact_until(&mut hdr, deadline, timeout_ms)?;

        let fin = (hdr[0] & 0x80) != 0;
        let rsv = (hdr[0] & 0x70) >> 4;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len_code = hdr[1] & 0x7F;

        let payload_len: u64 = match len_code {
            0..=125 => u64::from(len_code),
            126 => {
                let mut ext = [0u8; 2];
                self.read_exact_until(&mut ext, deadline, timeout_ms)?;
                u64::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                self.read_exact_until(&mut ext, deadline, timeout_ms)?;
                let n = u64::from_be_bytes(ext);
                if (n >> 63) != 0 {
                    return Err(CollectorError::Protocol(
                        "invalid WebSocket 64-bit frame length with MSB set".to_string(),
                    ));
                }
                n
            }
            _ => unreachable!(),
        };

        if payload_len > self.max_frame_bytes as u64 {
            return Err(CollectorError::Protocol(format!(
                "WebSocket frame ({payload_len} bytes) exceeds max frame limit ({} bytes)",
                self.max_frame_bytes
            )));
        }

        let mask_key = if masked {
            let mut key = [0u8; 4];
            self.read_exact_until(&mut key, deadline, timeout_ms)?;
            Some(key)
        } else {
            None
        };

        let len_usize = payload_len as usize;
        let mut payload = vec![0u8; len_usize];
        if len_usize > 0 {
            self.read_exact_until(&mut payload, deadline, timeout_ms)?;
        }
        if let Some(key) = mask_key {
            for (idx, byte) in payload.iter_mut().enumerate() {
                *byte ^= key[idx & 3];
            }
        }

        Ok((fin, rsv, opcode, payload))
    }

    fn read_exact_until(
        &mut self,
        dest: &mut [u8],
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<(), CollectorError> {
        let mut filled = 0usize;
        while filled < dest.len() && !self.read_buf.is_empty() {
            let (front, _) = self.read_buf.as_slices();
            let take = front.len().min(dest.len() - filled);
            dest[filled..filled + take].copy_from_slice(&front[..take]);
            self.read_buf.drain(..take);
            filled += take;
        }

        let mut tmp = [0u8; 8192];
        while filled < dest.len() {
            let rem = remaining_until(deadline, timeout_ms)?;
            self.stream.set_read_timeout(Some(rem))?;
            // Read directly into dest when enough remains, else buffer to reduce syscalls.
            let remaining_needed = dest.len() - filled;
            if remaining_needed >= tmp.len() {
                match self.stream.read(&mut dest[filled..]) {
                    Ok(0) => {
                        return Err(CollectorError::Connection(
                            "unexpected EOF on CDP WebSocket stream".to_string(),
                        ));
                    }
                    Ok(n) => filled += n,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) if is_timeout_error(&err) => {
                        return Err(CollectorError::Timeout {
                            collector: "cdp".to_string(),
                            timeout_ms,
                        });
                    }
                    Err(err) => return Err(CollectorError::Io(err)),
                }
            } else {
                match self.stream.read(&mut tmp) {
                    Ok(0) => {
                        return Err(CollectorError::Connection(
                            "unexpected EOF on CDP WebSocket stream".to_string(),
                        ));
                    }
                    Ok(n) => {
                        let take = n.min(remaining_needed);
                        dest[filled..filled + take].copy_from_slice(&tmp[..take]);
                        filled += take;
                        if n > take {
                            self.read_buf.extend(&tmp[take..n]);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) if is_timeout_error(&err) => {
                        return Err(CollectorError::Timeout {
                            collector: "cdp".to_string(),
                            timeout_ms,
                        });
                    }
                    Err(err) => return Err(CollectorError::Io(err)),
                }
            }
        }

        Ok(())
    }
}

fn decode_data_message(opcode: u8, payload: Vec<u8>) -> Result<WsMessage, CollectorError> {
    match opcode {
        0x1 => {
            let text = String::from_utf8(payload).map_err(|_| {
                CollectorError::Protocol("WebSocket text frame is not valid UTF-8".to_string())
            })?;
            Ok(WsMessage::Text(text))
        }
        0x2 => Ok(WsMessage::Binary(payload)),
        _ => Err(CollectorError::Protocol(format!(
            "invalid data opcode {opcode:#x}"
        ))),
    }
}

/// Computes RFC 6455 `Sec-WebSocket-Accept` from `Sec-WebSocket-Key`.
#[must_use]
pub fn compute_accept_key(ws_key: &str) -> String {
    let mut input = Vec::with_capacity(ws_key.len() + WS_GUID.len());
    input.extend_from_slice(ws_key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1(&input);
    base64_encode(&digest)
}

fn next_entropy_u64() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u64, |d| d.as_nanos() as u64);
    let pid = u64::from(std::process::id());
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    splitmix64(nanos ^ (pid.rotate_left(17)) ^ (seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)))
}

const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Minimal RFC 3174 SHA-1 implementation used solely for RFC 6455 WebSocket handshake.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &word) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Minimal RFC 4648 Base64 encoder.
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key_test_vector() {
        // RFC 6455 §1.3 canonical test vector
        assert_eq!(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn base64_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }
}
