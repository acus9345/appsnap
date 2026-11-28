//! Backend trait and request contract decoupled from concrete CDP/native collectors.

use appsnap_core::{CaptureOptions, CollectorError, Snapshot, TargetDescriptor};
use serde::{Deserialize, Serialize};

/// Parameters passed by the MCP server to [`McpBackend::capture_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CaptureRequest {
    /// Target selector: window title substring, `cdp:<query>`, target ID, or exe name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Explicit CDP endpoint (`port`, `host:port`, `http://...`, or `ws://...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_endpoint: Option<String>,
    /// Explicit opt-in for non-loopback CDP endpoints (defaults to `false`).
    #[serde(default)]
    pub allow_remote_cdp: bool,
    /// Explicit native process ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Capture options (sections, watch duration, budget, redaction, paths, timeout).
    #[serde(default)]
    pub options: CaptureOptions,
}

/// Abstract backend implemented by the CLI (`crates/appsnap`) or in-memory test mocks.
///
/// Keeping this trait in `appsnap-mcp` allows S4 to remain independent of the
/// concrete `appsnap-cdp` and `appsnap-native` crates while S5 wires them together.
pub trait McpBackend: Send + Sync {
    /// Lists discoverable targets, optionally probing extra local CDP `cdp_ports`.
    fn list_targets(&self, cdp_ports: &[u16]) -> Result<Vec<TargetDescriptor>, CollectorError>;

    /// Captures a [`Snapshot`] for the requested target and options.
    fn capture_snapshot(&self, request: &CaptureRequest) -> Result<Snapshot, CollectorError>;
}
