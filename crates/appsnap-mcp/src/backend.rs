//! Backend trait and request contract decoupled from concrete CDP/native collectors.

use std::path::PathBuf;

use appsnap_core::{
    CaptureOptions, CollectorError, DEFAULT_AGENT_ID, DEFAULT_BUDGET_CHARS, DEFAULT_TIMEOUT_MS,
    LogBatch, LogCursorStore, LogsSection, SectionMask, Snapshot, SnapshotStore, StreamCursorState,
    TargetDescriptor, denylist, enforce_logs_cap, normalize_cursor_path_key, redact_logs_section,
};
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

/// Parameters passed by the CLI or MCP server to [`McpBackend::collect_logs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_endpoint: Option<String>,
    #[serde(default)]
    pub allow_remote_cdp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log_paths: Vec<PathBuf>,
    #[serde(default)]
    pub since_last: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub watch_ms: u64,
    #[serde(default)]
    pub budget_chars: Option<usize>,
    #[serde(default = "default_true")]
    pub redact: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_true() -> bool {
    true
}

const fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

impl Default for LogsRequest {
    fn default() -> Self {
        Self {
            target: None,
            cdp_endpoint: None,
            allow_remote_cdp: false,
            pid: None,
            log_paths: Vec::new(),
            since_last: false,
            agent_id: None,
            watch_ms: 0,
            budget_chars: Some(DEFAULT_BUDGET_CHARS),
            redact: true,
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

impl LogsRequest {
    /// Returns the effective agent identifier (`"default"` when omitted or blank).
    #[must_use]
    pub fn effective_agent_id(&self) -> &str {
        self.agent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_AGENT_ID)
    }

    /// Converts this log request into a logs-only [`CaptureRequest`].
    #[must_use]
    pub fn to_capture_request(&self) -> CaptureRequest {
        CaptureRequest {
            target: self.target.clone(),
            cdp_endpoint: self.cdp_endpoint.clone(),
            allow_remote_cdp: self.allow_remote_cdp,
            pid: self.pid,
            options: CaptureOptions {
                sections: SectionMask {
                    ui: false,
                    logs: true,
                    network: false,
                    storage: false,
                    metrics: false,
                },
                watch_ms: self.watch_ms,
                budget_chars: self.budget_chars,
                redact: self.redact,
                include_bodies: false,
                log_paths: self.log_paths.clone(),
                storage_dirs: Vec::new(),
                timeout_ms: self.timeout_ms,
            },
        }
    }

    /// Computes a stable cursor key identifying the requested log source(s).
    #[must_use]
    pub fn cursor_key(&self) -> String {
        let mut parts = Vec::new();
        if let Some(ep) = self
            .cdp_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parts.push(format!("cdp:{ep}"));
        }
        if let Some(pid) = self.pid {
            parts.push(format!("pid:{pid}"));
        }
        if let Some(t) = self
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            parts.push(format!("target:{t}"));
        }
        if !self.log_paths.is_empty() {
            let paths = self
                .log_paths
                .iter()
                .map(|p| normalize_cursor_path_key(p))
                .collect::<Vec<_>>()
                .join("|");
            parts.push(format!("files:{paths}"));
        }
        if parts.is_empty() {
            "default".to_string()
        } else {
            parts.join("+")
        }
    }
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

    /// Collects log entries for `request`, optionally advancing and persisting a
    /// per-agent cursor under `store` when `request.since_last` is `true`.
    fn collect_logs(
        &self,
        request: &LogsRequest,
        store: &SnapshotStore,
    ) -> Result<LogBatch, CollectorError> {
        let mut snapshot = self.capture_snapshot(&request.to_capture_request())?;
        denylist::check_target_meta(&snapshot.target)?;
        enforce_logs_cap(&mut snapshot.logs);
        if request.redact {
            redact_logs_section(&mut snapshot.logs);
        }

        let agent_id = request.effective_agent_id().to_string();
        let cursor_key = request.cursor_key();
        if !request.since_last {
            return Ok(LogBatch::from_section(
                agent_id,
                cursor_key,
                snapshot.logs,
                request.redact,
                None,
            ));
        }

        let cursor_store = LogCursorStore::from_snapshot_store(store);
        let mut cursor_file = cursor_store
            .load(&agent_id)
            .map_err(|e| CollectorError::Other(format!("failed to load log cursor: {e}")))?;

        let stream = cursor_file
            .streams
            .entry(cursor_key.clone())
            .or_insert_with(|| StreamCursorState::new(cursor_key.clone()));
        let new_entries = stream.advance(&snapshot.logs.entries);
        cursor_store
            .save(&mut cursor_file)
            .map_err(|e| CollectorError::Other(format!("failed to save log cursor: {e}")))?;

        let logs = LogsSection {
            total_count: Some(new_entries.len()),
            entries: new_entries,
            truncated: false,
        };
        Ok(LogBatch::from_section(
            agent_id,
            cursor_key,
            logs,
            request.redact,
            None,
        ))
    }
}
