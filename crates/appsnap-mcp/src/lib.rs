//! Stdio JSON-RPC 2.0 MCP server for `appsnap`.
//!
//! Exposes five read-only/snapshot tools over MCP stdio transport:
//! - `appsnap_targets` — discover CDP and native targets (ADR-006 filtered)
//! - `appsnap_see` — capture and render compact budgeted text (or JSON / diff)
//! - `appsnap_capture` — capture, persist to [`SnapshotStore`], and return paths + summary
//! - `appsnap_diff` — diff two saved snapshots by ID or file path
//! - `appsnap_logs` — read or incrementally tail logs (`since_last` per-agent cursor)
//!
//! Concrete CDP/native wiring is injected via [`McpBackend`].

pub mod backend;
pub mod protocol;
pub mod server;
pub mod tools;

pub use appsnap_core::{CaptureOptions, CollectorError, Snapshot, SnapshotStore, TargetDescriptor};
pub use backend::{CaptureRequest, LogsRequest, McpBackend};
pub use protocol::{
    CallToolResult, DEFAULT_MAX_MESSAGE_BYTES, Framing, INTERNAL_ERROR, INVALID_PARAMS,
    INVALID_REQUEST, METHOD_NOT_FOUND, PARSE_ERROR, PROTOCOL_VERSION, ReadFrameError, RequestId,
    SUPPORTED_PROTOCOL_VERSIONS, ToolContent, ToolDefinition,
};
pub use server::{
    McpError, McpServer, ServerConfig, serve_io, serve_stdio, serve_stdio_with_config,
};
pub use tools::tool_definitions;

/// Stable crate name identifier used by the `appsnap` binary.
pub const CRATE_NAME: &str = "appsnap-mcp";
