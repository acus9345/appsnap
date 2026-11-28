//! Minimal pure-Rust HTTP/1.1 client for CDP `/json/list` and `/json/version` discovery.

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use appsnap_core::CollectorError;

use crate::endpoint::CdpEndpoint;

/// Maximum size allowed for an HTTP response header block (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Decoded HTTP response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
}

/// Connects a TCP stream to `endpoint`, enforcing the loopback guard and overall `deadline`.
pub(crate) fn connect_endpoint(
    endpoint: &CdpEndpoint,
    deadline: Instant,
    timeout_ms: u64,
    allow_remote: bool,
) -> Result<TcpStream, CollectorError> {
    let addrs = endpoint.resolve_addrs(allow_remote)?;
    let mut last_err: Option<io::Error> = None;

    for addr in addrs {
        let remaining = remaining_until(deadline, timeout_ms)?;
        match TcpStream::connect_timeout(&addr, remaining) {
            Ok(stream) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) if is_timeout_error(&err) => {
                return Err(CollectorError::Timeout {
                    collector: "cdp".to_string(),
                    timeout_ms,
                });
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "unable to connect".to_string());
    Err(CollectorError::Connection(format!(
        "failed to connect to CDP endpoint `{}`: {detail}",
        endpoint.to_url()
    )))
}

/// Performs an HTTP/1.1 GET request against `endpoint`, enforcing `max_body_bytes`
/// and `deadline`.
pub fn http_get(
    endpoint: &CdpEndpoint,
    deadline: Instant,
    timeout_ms: u64,
    max_body_bytes: usize,
    allow_remote: bool,
) -> Result<HttpResponse, CollectorError> {
    let mut stream = connect_endpoint(endpoint, deadline, timeout_ms, allow_remote)?;

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\nUser-Agent: appsnap-cdp/0.1\r\n\r\n",
        endpoint.path,
        endpoint.host_header()
    );
    write_all_until(&mut stream, request.as_bytes(), deadline, timeout_ms)?;

    let (header_bytes, leftover) =
        read_until_header_end(&mut stream, deadline, timeout_ms, MAX_HEADER_BYTES)?;
    let header_text = std::str::from_utf8(&header_bytes).map_err(|_| {
        CollectorError::Protocol("CDP HTTP response headers are not valid UTF-8".to_string())
    })?;

    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().ok_or_else(|| {
        CollectorError::Protocol("empty CDP HTTP response status line".to_string())
    })?;
    let status_code = parse_status_code(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name_trim = name.trim();
            let val_trim = value.trim();
            if name_trim.eq_ignore_ascii_case("content-length") {
                let parsed = val_trim.parse::<usize>().map_err(|_| {
                    CollectorError::Protocol(format!("invalid Content-Length `{val_trim}`"))
                })?;
                if parsed > max_body_bytes {
                    return Err(CollectorError::Protocol(format!(
                        "CDP HTTP response body ({parsed} bytes) exceeds limit ({max_body_bytes} bytes)"
                    )));
                }
                content_length = Some(parsed);
            } else if name_trim.eq_ignore_ascii_case("transfer-encoding")
                && val_trim.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body = if is_chunked {
        read_chunked_body(&mut stream, leftover, deadline, timeout_ms, max_body_bytes)?
    } else if let Some(len) = content_length {
        read_exact_body(&mut stream, leftover, len, deadline, timeout_ms)?
    } else {
        read_to_eof_body(&mut stream, leftover, deadline, timeout_ms, max_body_bytes)?
    };

    Ok(HttpResponse { status_code, body })
}

/// Performs an HTTP GET request and deserializes the JSON response body.
pub fn http_get_json<T: serde::de::DeserializeOwned>(
    endpoint: &CdpEndpoint,
    timeout_ms: u64,
    max_body_bytes: usize,
    allow_remote: bool,
) -> Result<T, CollectorError> {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
    let resp = http_get(endpoint, deadline, timeout_ms, max_body_bytes, allow_remote)?;
    if !(200..300).contains(&resp.status_code) {
        return Err(CollectorError::Protocol(format!(
            "CDP endpoint `{}` returned HTTP {}",
            endpoint.to_url(),
            resp.status_code
        )));
    }
    serde_json::from_slice(&resp.body).map_err(|err| {
        CollectorError::Protocol(format!(
            "invalid JSON from CDP endpoint `{}`: {err}",
            endpoint.to_url()
        ))
    })
}

pub(crate) fn remaining_until(
    deadline: Instant,
    timeout_ms: u64,
) -> Result<Duration, CollectorError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(CollectorError::Timeout {
            collector: "cdp".to_string(),
            timeout_ms,
        });
    }
    let rem = deadline.saturating_duration_since(now);
    Ok(rem.max(Duration::from_millis(1)))
}

pub(crate) fn is_timeout_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

pub(crate) fn write_all_until(
    stream: &mut TcpStream,
    mut buf: &[u8],
    deadline: Instant,
    timeout_ms: u64,
) -> Result<(), CollectorError> {
    while !buf.is_empty() {
        let rem = remaining_until(deadline, timeout_ms)?;
        stream.set_write_timeout(Some(rem))?;
        match stream.write(buf) {
            Ok(0) => {
                return Err(CollectorError::Connection(
                    "CDP socket closed while writing".to_string(),
                ));
            }
            Ok(n) => buf = &buf[n..],
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) if is_timeout_error(&err) => {
                return Err(CollectorError::Timeout {
                    collector: "cdp".to_string(),
                    timeout_ms,
                });
            }
            Err(err) => return Err(CollectorError::Io(err)),
        }
    }
    Ok(())
}

pub(crate) fn read_chunk_until(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
    timeout_ms: u64,
) -> Result<usize, CollectorError> {
    loop {
        let rem = remaining_until(deadline, timeout_ms)?;
        stream.set_read_timeout(Some(rem))?;
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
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

pub(crate) fn read_until_header_end(
    stream: &mut TcpStream,
    deadline: Instant,
    timeout_ms: u64,
    max_header_bytes: usize,
) -> Result<(Vec<u8>, Vec<u8>), CollectorError> {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(pos) = find_crlf_crlf(&raw) {
            let leftover = raw.split_off(pos + 4);
            raw.truncate(pos);
            return Ok((raw, leftover));
        }
        if raw.len() >= max_header_bytes {
            return Err(CollectorError::Protocol(format!(
                "CDP HTTP response headers exceeded {max_header_bytes} bytes"
            )));
        }
        let n = read_chunk_until(stream, &mut chunk, deadline, timeout_ms)?;
        if n == 0 {
            return Err(CollectorError::Protocol(
                "CDP connection closed before HTTP headers completed".to_string(),
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

pub(crate) fn parse_status_code(status_line: &str) -> Result<u16, CollectorError> {
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err(CollectorError::Protocol(format!(
            "malformed HTTP status line `{status_line}`"
        )));
    }
    let code_str = parts.next().ok_or_else(|| {
        CollectorError::Protocol(format!("missing status code in `{status_line}`"))
    })?;
    code_str
        .parse::<u16>()
        .map_err(|_| CollectorError::Protocol(format!("invalid HTTP status code `{code_str}`")))
}

fn read_exact_body(
    stream: &mut TcpStream,
    mut body: Vec<u8>,
    expected_len: usize,
    deadline: Instant,
    timeout_ms: u64,
) -> Result<Vec<u8>, CollectorError> {
    if body.len() > expected_len {
        body.truncate(expected_len);
        return Ok(body);
    }
    body.reserve(expected_len.saturating_sub(body.len()));
    let mut chunk = [0u8; 8192];
    while body.len() < expected_len {
        let to_read = (expected_len - body.len()).min(chunk.len());
        let n = read_chunk_until(stream, &mut chunk[..to_read], deadline, timeout_ms)?;
        if n == 0 {
            return Err(CollectorError::Protocol(format!(
                "unexpected EOF reading CDP HTTP body ({} of {expected_len} bytes)",
                body.len()
            )));
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

fn read_to_eof_body(
    stream: &mut TcpStream,
    mut body: Vec<u8>,
    deadline: Instant,
    timeout_ms: u64,
    max_body_bytes: usize,
) -> Result<Vec<u8>, CollectorError> {
    if body.len() > max_body_bytes {
        return Err(CollectorError::Protocol(format!(
            "CDP HTTP response body exceeded {max_body_bytes} bytes"
        )));
    }
    let mut chunk = [0u8; 8192];
    loop {
        let n = read_chunk_until(stream, &mut chunk, deadline, timeout_ms)?;
        if n == 0 {
            return Ok(body);
        }
        if body.len().saturating_add(n) > max_body_bytes {
            return Err(CollectorError::Protocol(format!(
                "CDP HTTP response body exceeded {max_body_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk[..n]);
    }
}

fn read_chunked_body(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
    deadline: Instant,
    timeout_ms: u64,
    max_body_bytes: usize,
) -> Result<Vec<u8>, CollectorError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        // Read chunk-size line ending in \r\n
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 1024 {
                return Err(CollectorError::Protocol(
                    "overlong HTTP chunk size line".to_string(),
                ));
            }
            let n = read_chunk_until(stream, &mut tmp, deadline, timeout_ms)?;
            if n == 0 {
                return Err(CollectorError::Protocol(
                    "unexpected EOF in chunked HTTP response".to_string(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| CollectorError::Protocol("non-UTF-8 HTTP chunk size line".to_string()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            CollectorError::Protocol(format!("invalid HTTP chunk size `{size_hex}`"))
        })?;
        buf.drain(..line_end + 2);

        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > max_body_bytes {
            return Err(CollectorError::Protocol(format!(
                "chunked CDP HTTP response exceeded {max_body_bytes} bytes"
            )));
        }

        // Need chunk_size + 2 bytes (trailing \r\n)
        let needed = chunk_size + 2;
        while buf.len() < needed {
            let n = read_chunk_until(stream, &mut tmp, deadline, timeout_ms)?;
            if n == 0 {
                return Err(CollectorError::Protocol(
                    "unexpected EOF inside HTTP chunk payload".to_string(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
        }

        if &buf[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err(CollectorError::Protocol(
                "missing CRLF after HTTP chunk payload".to_string(),
            ));
        }
        out.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..needed);
    }

    Ok(out)
}
