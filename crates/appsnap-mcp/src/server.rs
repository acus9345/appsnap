//! Stdio JSON-RPC 2.0 MCP server loop and request router.

use std::io::{BufRead, Write};

use appsnap_core::{MAX_FRAME_BYTES, SnapshotStore};
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::backend::McpBackend;
use crate::protocol::{
    DEFAULT_MAX_MESSAGE_BYTES, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR,
    PROTOCOL_VERSION, ReadFrameError, RequestId, SUPPORTED_PROTOCOL_VERSIONS, jsonrpc_error,
    jsonrpc_result, read_frame, write_frame,
};
use crate::tools::{dispatch_tool, tool_definitions};

/// Configuration for [`McpServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Server name reported in `initialize.serverInfo.name`.
    pub server_name: String,
    /// Server version reported in `initialize.serverInfo.version`.
    pub server_version: String,
    /// Maximum accepted inbound message size in bytes (clamped to `1..=MAX_FRAME_BYTES`).
    pub max_message_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            server_name: "appsnap".to_string(),
            server_version: env!("CARGO_PKG_VERSION").to_string(),
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
        }
    }
}

impl ServerConfig {
    fn effective_max_message_bytes(&self) -> usize {
        self.max_message_bytes.clamp(1, MAX_FRAME_BYTES)
    }
}

/// Top-level I/O error returned by [`serve_stdio`] / [`serve_io`].
#[derive(Debug, Error)]
pub enum McpError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Stateful JSON-RPC 2.0 MCP server bound to a [`McpBackend`] and [`SnapshotStore`].
pub struct McpServer<'a> {
    backend: &'a dyn McpBackend,
    store: &'a SnapshotStore,
    config: ServerConfig,
    initialized: bool,
}

impl<'a> McpServer<'a> {
    /// Creates a new MCP server with [`ServerConfig::default`].
    #[must_use]
    pub fn new(backend: &'a dyn McpBackend, store: &'a SnapshotStore) -> Self {
        Self::with_config(backend, store, ServerConfig::default())
    }

    /// Creates a new MCP server with an explicit [`ServerConfig`].
    #[must_use]
    pub fn with_config(
        backend: &'a dyn McpBackend,
        store: &'a SnapshotStore,
        config: ServerConfig,
    ) -> Self {
        Self {
            backend,
            store,
            config,
            initialized: false,
        }
    }

    /// Returns `true` once the client has completed `initialize` (or sent
    /// `notifications/initialized`).
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Runs the JSON-RPC 2.0 loop over arbitrary `BufRead`/`Write` streams until EOF.
    pub fn serve_io<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> Result<(), McpError> {
        let max_bytes = self.config.effective_max_message_bytes();

        loop {
            match read_frame(&mut reader, max_bytes) {
                Ok(None) => return Ok(()),
                Ok(Some((framing, raw))) => {
                    if let Some(response) = self.handle_raw(&raw) {
                        write_frame(&mut writer, framing, &response)?;
                    }
                }
                Err(ReadFrameError::TooLarge { framing, max_bytes }) => {
                    let resp = jsonrpc_error(
                        None,
                        INVALID_REQUEST,
                        format!("message exceeds maximum size of {max_bytes} bytes"),
                    );
                    write_frame(&mut writer, framing, &resp)?;
                }
                Err(ReadFrameError::InvalidFraming { framing, message }) => {
                    let resp = jsonrpc_error(None, INVALID_REQUEST, message);
                    write_frame(&mut writer, framing, &resp)?;
                }
                Err(ReadFrameError::InvalidUtf8 { framing, source }) => {
                    let resp = jsonrpc_error(
                        None,
                        PARSE_ERROR,
                        format!("invalid UTF-8 payload: {source}"),
                    );
                    write_frame(&mut writer, framing, &resp)?;
                }
                Err(ReadFrameError::Io(err)) => return Err(McpError::Io(err)),
            }
        }
    }

    /// Processes a single raw JSON-RPC 2.0 payload string.
    ///
    /// Returns `None` for notifications (no response required per JSON-RPC 2.0).
    #[must_use]
    pub fn handle_raw(&mut self, raw: &str) -> Option<Value> {
        let value: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(err) => {
                return Some(jsonrpc_error(
                    None,
                    PARSE_ERROR,
                    format!("parse error: {err}"),
                ));
            }
        };
        self.handle_value(value)
    }

    /// Processes a single parsed JSON value as a JSON-RPC 2.0 message.
    #[must_use]
    pub fn handle_value(&mut self, value: Value) -> Option<Value> {
        let Value::Object(map) = value else {
            return Some(jsonrpc_error(
                None,
                INVALID_REQUEST,
                "JSON-RPC request must be a JSON object",
            ));
        };

        // Distinguish notification (missing `id`) from request (`id` present).
        let req_id = match map.get("id") {
            None => None,
            Some(id_val) => match RequestId::from_json(id_val) {
                Some(id) => Some(id),
                None => {
                    return Some(jsonrpc_error(
                        None,
                        INVALID_REQUEST,
                        "JSON-RPC `id` must be a string or integer",
                    ));
                }
            },
        };

        // Validate JSON-RPC version strictly.
        match map.get("jsonrpc").and_then(Value::as_str) {
            Some("2.0") => {}
            _ => {
                return Some(jsonrpc_error(
                    req_id.as_ref(),
                    INVALID_REQUEST,
                    "`jsonrpc` must be \"2.0\"",
                ));
            }
        }

        let Some(method) = map.get("method").and_then(Value::as_str) else {
            return Some(jsonrpc_error(
                req_id.as_ref(),
                INVALID_REQUEST,
                "`method` must be a string",
            ));
        };

        let params = map.get("params");

        // Notifications omit `id` and never produce a response.
        let Some(id) = req_id else {
            self.handle_notification(method, params);
            return None;
        };

        Some(self.handle_request(&id, method, params))
    }

    fn handle_notification(&mut self, method: &str, _params: Option<&Value>) {
        if method == "notifications/initialized" {
            self.initialized = true;
        }
        // Per JSON-RPC 2.0, notifications (including `notifications/cancelled`
        // or unknown notifications) never receive a response.
    }

    fn handle_request(&mut self, id: &RequestId, method: &str, params: Option<&Value>) -> Value {
        match method {
            "initialize" => self.handle_initialize(id, params),
            "ping" => jsonrpc_result(id, json!({})),
            "tools/list" => self.handle_tools_list(id, params),
            "tools/call" => self.handle_tools_call(id, params),
            other => jsonrpc_error(
                id.into(),
                METHOD_NOT_FOUND,
                format!("method not found: `{other}`"),
            ),
        }
    }

    fn handle_initialize(&mut self, id: &RequestId, params: Option<&Value>) -> Value {
        let negotiated_version = match params {
            None | Some(Value::Null) => PROTOCOL_VERSION,
            Some(Value::Object(obj)) => match obj.get("protocolVersion") {
                None | Some(Value::Null) => PROTOCOL_VERSION,
                Some(Value::String(requested)) => {
                    if let Some(&matched) = SUPPORTED_PROTOCOL_VERSIONS
                        .iter()
                        .find(|&&v| v == requested.as_str())
                    {
                        matched
                    } else {
                        PROTOCOL_VERSION
                    }
                }
                Some(_) => {
                    return jsonrpc_error(
                        Some(id),
                        INVALID_PARAMS,
                        "`protocolVersion` must be a string",
                    );
                }
            },
            Some(_) => {
                return jsonrpc_error(
                    Some(id),
                    INVALID_PARAMS,
                    "`initialize` params must be an object",
                );
            }
        };

        self.initialized = true;

        jsonrpc_result(
            id,
            json!({
                "protocolVersion": negotiated_version,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": self.config.server_name,
                    "version": self.config.server_version,
                },
                "instructions": "Capture a running app's whole state (UI tree, logs, network, storage) as compact, redacted, diffable text. Use appsnap_targets to discover targets, appsnap_see to inspect, appsnap_capture to persist a snapshot, and appsnap_diff to compare snapshots."
            }),
        )
    }

    fn handle_tools_list(&self, id: &RequestId, params: Option<&Value>) -> Value {
        if let Some(p) = params {
            if !p.is_null() && !p.is_object() {
                return jsonrpc_error(
                    Some(id),
                    INVALID_PARAMS,
                    "`tools/list` params must be an object",
                );
            }
        }
        jsonrpc_result(id, json!({ "tools": tool_definitions() }))
    }

    fn handle_tools_call(&self, id: &RequestId, params: Option<&Value>) -> Value {
        let Some(Value::Object(obj)) = params else {
            return jsonrpc_error(
                Some(id),
                INVALID_PARAMS,
                "`tools/call` params must be an object",
            );
        };

        let Some(name) = obj.get("name").and_then(Value::as_str) else {
            return jsonrpc_error(
                Some(id),
                INVALID_PARAMS,
                "`tools/call` requires string `name`",
            );
        };

        let empty_args = Map::new();
        let arguments = match obj.get("arguments") {
            None | Some(Value::Null) => &empty_args,
            Some(Value::Object(map)) => map,
            Some(_) => {
                return jsonrpc_error(
                    Some(id),
                    INVALID_PARAMS,
                    "`tools/call` `arguments` must be an object",
                );
            }
        };

        match dispatch_tool(name, arguments, self.backend, self.store) {
            Ok(result) => match serde_json::to_value(result) {
                Ok(val) => jsonrpc_result(id, val),
                Err(err) => jsonrpc_error(
                    Some(id),
                    crate::protocol::INTERNAL_ERROR,
                    format!("failed to serialize tool result: {err}"),
                ),
            },
            Err(err) => jsonrpc_error(Some(id), INVALID_PARAMS, err.0),
        }
    }
}

/// Runs the MCP server over standard input and standard output with default config.
pub fn serve_stdio(backend: &dyn McpBackend, store: &SnapshotStore) -> Result<(), McpError> {
    serve_stdio_with_config(backend, store, ServerConfig::default())
}

/// Runs the MCP server over standard input and standard output with custom config.
pub fn serve_stdio_with_config(
    backend: &dyn McpBackend,
    store: &SnapshotStore,
    config: ServerConfig,
) -> Result<(), McpError> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let reader = stdin.lock();
    let writer = stdout.lock();
    let mut server = McpServer::with_config(backend, store, config);
    server.serve_io(reader, writer)
}

/// Convenience helper running the MCP server over custom `BufRead`/`Write` streams.
pub fn serve_io<R: BufRead, W: Write>(
    backend: &dyn McpBackend,
    store: &SnapshotStore,
    reader: R,
    writer: W,
) -> Result<(), McpError> {
    let mut server = McpServer::new(backend, store);
    server.serve_io(reader, writer)
}
