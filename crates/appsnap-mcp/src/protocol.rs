//! JSON-RPC 2.0 & MCP protocol data types and bounded stdio framing.

use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

/// JSON-RPC 2.0: Invalid JSON was received by the server.
pub const PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0: The JSON sent is not a valid Request object.
pub const INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0: The method does not exist or is not available.
pub const METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0: Invalid method parameter(s).
pub const INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0: Internal JSON-RPC error.
pub const INTERNAL_ERROR: i64 = -32603;

/// Default MCP protocol version advertised by this server.
pub const PROTOCOL_VERSION: &str = "2025-03-26";

/// MCP protocol versions accepted during `initialize` negotiation.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];

/// Default maximum bytes accepted for a single inbound stdio message (1 MiB).
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Maximum header lines accepted when a client uses `Content-Length` framing.
const MAX_HEADER_LINES: usize = 32;
/// Maximum byte length of a single `Content-Length` header line.
const MAX_HEADER_LINE_BYTES: usize = 4 * 1024;

/// Framing format detected on an inbound stdio message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// Newline-delimited JSON-RPC 2.0 (standard MCP stdio transport).
    Newline,
    /// HTTP-style `Content-Length: N\r\n\r\n<json>` framing (LSP compatibility).
    ContentLength,
}

/// Errors produced while reading a single framed message from stdin.
#[derive(Debug, Error)]
pub enum ReadFrameError {
    #[error("inbound message exceeds maximum size of {max_bytes} bytes")]
    TooLarge { framing: Framing, max_bytes: usize },

    #[error("invalid message framing: {message}")]
    InvalidFraming { framing: Framing, message: String },

    #[error("inbound message is not valid UTF-8: {source}")]
    InvalidUtf8 {
        framing: Framing,
        #[source]
        source: std::string::FromUtf8Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl ReadFrameError {
    /// Returns the framing format associated with the failed frame, if known.
    #[must_use]
    pub const fn framing(&self) -> Option<Framing> {
        match self {
            Self::TooLarge { framing, .. }
            | Self::InvalidFraming { framing, .. }
            | Self::InvalidUtf8 { framing, .. } => Some(*framing),
            Self::Io(_) => None,
        }
    }
}

/// JSON-RPC 2.0 request/response identifier.
///
/// MCP restricts request IDs to strings or integers (never `null`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestId {
    String(String),
    Number(serde_json::Number),
}

impl RequestId {
    /// Converts a JSON value into a valid JSON-RPC/MCP request ID.
    pub fn from_json(value: &Value) -> Option<Self> {
        match value {
            Value::String(s) => Some(Self::String(s.clone())),
            Value::Number(n) if n.is_i64() || n.is_u64() => Some(Self::Number(n.clone())),
            _ => None,
        }
    }

    /// Converts back to a `serde_json::Value`.
    #[must_use]
    pub fn to_json(&self) -> Value {
        match self {
            Self::String(s) => Value::String(s.clone()),
            Self::Number(n) => Value::Number(n.clone()),
        }
    }
}

/// Tool definition returned by `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Single content item inside a `tools/call` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolContent {
    Text { text: String },
}

/// Result payload returned by `tools/call`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallToolResult {
    pub content: Vec<ToolContent>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_error: bool,
}

const fn is_false(b: &bool) -> bool {
    !*b
}

impl CallToolResult {
    /// Creates a successful text tool result.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content: vec![ToolContent::Text { text: text.into() }],
            is_error: false,
        }
    }

    /// Creates a tool-execution error result (`isError: true`).
    #[must_use]
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            content: vec![ToolContent::Text {
                text: message.into(),
            }],
            is_error: true,
        }
    }
}

/// Builds a canonical JSON-RPC 2.0 success response object.
#[must_use]
pub fn jsonrpc_result(id: &RequestId, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id.to_json(),
        "result": result,
    })
}

/// Builds a canonical JSON-RPC 2.0 error response object.
#[must_use]
pub fn jsonrpc_error(id: Option<&RequestId>, code: i64, message: impl Into<String>) -> Value {
    let id_val = id.map_or(Value::Null, RequestId::to_json);
    json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

/// Reads the next framed message from `reader`, enforcing a strict `max_bytes`
/// cap without unbounded memory allocation.
///
/// Returns `Ok(None)` cleanly on EOF. Supports both standard MCP NDJSON framing
/// and `Content-Length` header framing.
pub fn read_frame<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<(Framing, String)>, ReadFrameError> {
    loop {
        let Some(first_line_bytes) = read_bounded_line(reader, max_bytes, Framing::Newline)? else {
            return Ok(None);
        };
        let trimmed = trim_ascii_bytes(&first_line_bytes);
        if trimmed.is_empty() {
            // Skip blank keepalive/separator lines cleanly.
            continue;
        }

        let is_content_length =
            strip_ascii_prefix_ignore_case(trimmed, b"content-length:").is_some();
        let is_content_type = strip_ascii_prefix_ignore_case(trimmed, b"content-type:").is_some();
        if is_content_length || is_content_type {
            let mut content_length: Option<usize> = None;
            let mut header_count = 0usize;
            let mut current_line = trimmed.to_vec();

            loop {
                header_count += 1;
                if let Some(len_bytes) =
                    strip_ascii_prefix_ignore_case(&current_line, b"content-length:")
                {
                    if content_length.is_some() {
                        return Err(ReadFrameError::InvalidFraming {
                            framing: Framing::ContentLength,
                            message: "duplicate Content-Length header".into(),
                        });
                    }
                    let len_str =
                        std::str::from_utf8(trim_ascii_bytes(len_bytes)).map_err(|_| {
                            ReadFrameError::InvalidFraming {
                                framing: Framing::ContentLength,
                                message: "non-UTF-8 Content-Length".into(),
                            }
                        })?;
                    let parsed_len: usize =
                        len_str
                            .parse()
                            .map_err(|_| ReadFrameError::InvalidFraming {
                                framing: Framing::ContentLength,
                                message: format!("invalid Content-Length `{len_str}`"),
                            })?;
                    content_length = Some(parsed_len);
                }

                if header_count >= MAX_HEADER_LINES {
                    return Err(ReadFrameError::InvalidFraming {
                        framing: Framing::ContentLength,
                        message: "too many header lines".into(),
                    });
                }

                let Some(hdr) =
                    read_bounded_line(reader, MAX_HEADER_LINE_BYTES, Framing::ContentLength)?
                else {
                    return Err(ReadFrameError::InvalidFraming {
                        framing: Framing::ContentLength,
                        message: "unexpected EOF inside Content-Length headers".into(),
                    });
                };
                let hdr_trimmed = trim_ascii_bytes(&hdr);
                if hdr_trimmed.is_empty() {
                    break;
                }
                current_line = hdr_trimmed.to_vec();
            }

            let Some(content_length) = content_length else {
                return Err(ReadFrameError::InvalidFraming {
                    framing: Framing::ContentLength,
                    message: "missing Content-Length header".into(),
                });
            };

            if content_length > max_bytes {
                drain_exact(reader, content_length)?;
                return Err(ReadFrameError::TooLarge {
                    framing: Framing::ContentLength,
                    max_bytes,
                });
            }

            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body).map_err(|err| {
                if err.kind() == std::io::ErrorKind::UnexpectedEof {
                    ReadFrameError::InvalidFraming {
                        framing: Framing::ContentLength,
                        message: "unexpected EOF while reading Content-Length body".into(),
                    }
                } else {
                    ReadFrameError::Io(err)
                }
            })?;

            let text = String::from_utf8(body).map_err(|source| ReadFrameError::InvalidUtf8 {
                framing: Framing::ContentLength,
                source,
            })?;
            return Ok(Some((Framing::ContentLength, text)));
        }

        let text =
            String::from_utf8(trimmed.to_vec()).map_err(|source| ReadFrameError::InvalidUtf8 {
                framing: Framing::Newline,
                source,
            })?;
        return Ok(Some((Framing::Newline, text)));
    }
}

/// Writes a JSON-RPC response using the matched framing format and flushes.
pub fn write_frame<W: Write>(
    writer: &mut W,
    framing: Framing,
    payload: &Value,
) -> std::io::Result<()> {
    let serialized = serde_json::to_string(payload)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    match framing {
        Framing::Newline => {
            writer.write_all(serialized.as_bytes())?;
            writer.write_all(b"\n")?;
        }
        Framing::ContentLength => {
            write!(writer, "Content-Length: {}\r\n\r\n", serialized.len())?;
            writer.write_all(serialized.as_bytes())?;
        }
    }
    writer.flush()
}

/// Reads a single `\n`-terminated line up to `max_bytes` bytes.
///
/// If the line exceeds `max_bytes`, drains the remainder of the line up to `\n`
/// or EOF without buffering it so the stream stays synchronized for future frames.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    framing: Framing,
) -> Result<Option<Vec<u8>>, ReadFrameError> {
    let mut buf = Vec::new();
    let mut saw_any = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if saw_any { Ok(Some(buf)) } else { Ok(None) };
        }
        saw_any = true;

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..nl_pos];
            let consume = nl_pos + 1;
            if buf.len() + chunk.len() > max_bytes {
                reader.consume(consume);
                return Err(ReadFrameError::TooLarge { framing, max_bytes });
            }
            buf.extend_from_slice(chunk);
            reader.consume(consume);
            return Ok(Some(buf));
        }

        let avail_len = available.len();
        if buf.len() + avail_len > max_bytes {
            reader.consume(avail_len);
            drain_until_newline(reader)?;
            return Err(ReadFrameError::TooLarge { framing, max_bytes });
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

fn drain_until_newline<R: BufRead>(reader: &mut R) -> std::io::Result<()> {
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(());
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            reader.consume(nl_pos + 1);
            return Ok(());
        }
        let n = available.len();
        reader.consume(n);
    }
}

fn drain_exact<R: BufRead>(reader: &mut R, mut remaining: usize) -> std::io::Result<()> {
    while remaining > 0 {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(());
        }
        let step = available.len().min(remaining);
        reader.consume(step);
        remaining -= step;
    }
    Ok(())
}

fn trim_ascii_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn strip_ascii_prefix_ignore_case<'a>(input: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    if input.len() < prefix.len() {
        return None;
    }
    let (head, tail) = input.split_at(prefix.len());
    if head.eq_ignore_ascii_case(prefix) {
        Some(tail)
    } else {
        None
    }
}
