//! Shared snapshot intermediate representation (IR) and capture configuration.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

/// Current snapshot schema version.
pub const SCHEMA_VERSION: u32 = 1;
/// Default character budget for compact text rendering.
pub const DEFAULT_BUDGET_CHARS: usize = 12_000;
/// Default per-collector timeout in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 5_000;

/// Hard collector cap: maximum UI nodes retained per snapshot.
pub const MAX_UI_NODES: usize = 2_000;
/// Hard collector cap: maximum log entries retained per snapshot.
pub const MAX_LOG_ENTRIES: usize = 500;
/// Hard collector cap: maximum network requests or sockets retained per snapshot.
pub const MAX_NETWORK_ENTRIES: usize = 500;
/// Hard collector cap: maximum storage items retained per snapshot.
pub const MAX_STORAGE_ITEMS: usize = 500;
/// Maximum characters rendered for a single field value in text output.
pub const MAX_VALUE_RENDER_CHARS: usize = 256;
/// Maximum HTTP or WebSocket frame size accepted by collectors (8 MiB).
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Runtime collector source kind for a captured target.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Cdp,
    #[default]
    Native,
    #[serde(rename = "cdp+native", alias = "hybrid")]
    Hybrid,
    Mock,
}

impl fmt::Display for TargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cdp => f.write_str("cdp"),
            Self::Native => f.write_str("native"),
            Self::Hybrid => f.write_str("cdp+native"),
            Self::Mock => f.write_str("mock"),
        }
    }
}

/// Complete captured state of an application at a point in time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema_version: u32,
    pub captured_at: String,
    pub target: TargetMeta,
    #[serde(default)]
    pub ui: UiSection,
    #[serde(default)]
    pub logs: LogsSection,
    #[serde(default)]
    pub network: NetworkSection,
    #[serde(default)]
    pub storage: StorageSection,
    #[serde(default)]
    pub metrics: MetricsSection,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default = "default_true")]
    pub redacted: bool,
}

const fn default_true() -> bool {
    true
}

impl Snapshot {
    /// Creates an empty snapshot with the current schema version and an explicit
    /// RFC 3339 timestamp.
    #[must_use]
    pub fn new(target: TargetMeta, captured_at: impl Into<String>) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            captured_at: captured_at.into(),
            target,
            ui: UiSection::default(),
            logs: LogsSection::default(),
            network: NetworkSection::default(),
            storage: StorageSection::default(),
            metrics: MetricsSection::default(),
            warnings: Vec::new(),
            redacted: true,
        }
    }

    /// Creates an empty snapshot stamped with the current UTC time.
    #[must_use]
    pub fn now(target: TargetMeta) -> Self {
        let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        Self::new(target, ts)
    }

    /// Enforces hard collector caps across every section, preserving original
    /// totals when truncation occurs.
    pub fn enforce_caps(&mut self) {
        if self.ui.nodes.len() > MAX_UI_NODES {
            let total = self.ui.effective_total();
            self.ui.total_count = Some(total);
            self.ui.nodes.truncate(MAX_UI_NODES);
            self.ui.truncated = true;
        }
        if self.logs.entries.len() > MAX_LOG_ENTRIES {
            let total = self.logs.effective_total();
            self.logs.total_count = Some(total);
            // Keep the newest entries when capping logs.
            let drop_count = self.logs.entries.len() - MAX_LOG_ENTRIES;
            self.logs.entries.drain(..drop_count);
            self.logs.truncated = true;
        }
        if self.network.requests.len() > MAX_NETWORK_ENTRIES {
            let total = self.network.effective_total_requests();
            self.network.total_requests = Some(total);
            let drop_count = self.network.requests.len() - MAX_NETWORK_ENTRIES;
            self.network.requests.drain(..drop_count);
            self.network.truncated = true;
        }
        if self.network.sockets.len() > MAX_NETWORK_ENTRIES {
            let total = self.network.effective_total_sockets();
            self.network.total_sockets = Some(total);
            self.network.sockets.truncate(MAX_NETWORK_ENTRIES);
            self.network.truncated = true;
        }
        if self.storage.items.len() > MAX_STORAGE_ITEMS {
            let total = self.storage.effective_total();
            self.storage.total_count = Some(total);
            self.storage.items.truncate(MAX_STORAGE_ITEMS);
            self.storage.truncated = true;
        }
    }
}

/// Metadata identifying the captured application target.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TargetMeta {
    pub label: String,
    #[serde(default)]
    pub kind: TargetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<(u32, u32)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub focus_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

impl TargetMeta {
    /// Returns a stable, filesystem-safe slug representing this target for
    /// snapshot filenames and `--diff` history lookups.
    #[must_use]
    pub fn target_key(&self) -> String {
        if !self.label.trim().is_empty() {
            return slugify(&self.label);
        }
        if let Some(title) = self.title.as_deref().filter(|s| !s.trim().is_empty()) {
            return slugify(title);
        }
        if let Some(exe) = self.exe.as_deref().filter(|s| !s.trim().is_empty()) {
            let base = exe.rsplit(['\\', '/']).next().unwrap_or(exe);
            return slugify(base);
        }
        if let Some(url) = self.url.as_deref().filter(|s| !s.trim().is_empty()) {
            return slugify(url);
        }
        if let Some(pid) = self.pid {
            return format!("pid-{pid}");
        }
        "app".to_string()
    }
}

/// Captured UI accessibility / control tree section.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UiSection {
    #[serde(default)]
    pub nodes: Vec<UiNode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_count: Option<usize>,
    #[serde(default)]
    pub truncated: bool,
}

impl UiSection {
    /// Total UI nodes reported by the collector before any cap/truncation.
    #[must_use]
    pub fn effective_total(&self) -> usize {
        self.total_count
            .unwrap_or(self.nodes.len())
            .max(self.nodes.len())
    }
}

/// Single UI element in the captured tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiNode {
    pub id: String,
    pub role: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub states: Vec<String>,
    #[serde(default)]
    pub depth: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<(i32, i32, i32, i32)>,
}

impl UiNode {
    /// Returns `true` when this node represents an error, alert, or focused
    /// control that should always be prioritized under tight render budgets.
    #[must_use]
    pub fn is_high_priority(&self) -> bool {
        let role = self.role.to_ascii_lowercase();
        if matches!(
            role.as_str(),
            "alert" | "alertdialog" | "status" | "error" | "banner"
        ) {
            return true;
        }
        if self.states.iter().any(|s| {
            let lower = s.to_ascii_lowercase();
            matches!(lower.as_str(), "focused" | "invalid" | "error" | "busy")
        }) {
            return true;
        }
        let lower_name = self.name.to_ascii_lowercase();
        lower_name.contains("error")
            || lower_name.contains("failed")
            || lower_name.contains("exception")
    }

    /// Returns `true` for key structural or interactive nodes (medium priority).
    #[must_use]
    pub fn is_interactive_or_landmark(&self) -> bool {
        let role = self.role.to_ascii_lowercase();
        matches!(
            role.as_str(),
            "button"
                | "input"
                | "textbox"
                | "edit"
                | "searchbox"
                | "combobox"
                | "checkbox"
                | "radio"
                | "switch"
                | "link"
                | "heading"
                | "dialog"
                | "nav"
                | "navigation"
                | "tab"
                | "menuitem"
        ) || self.states.iter().any(|s| {
            matches!(
                s.to_ascii_lowercase().as_str(),
                "current" | "selected" | "checked"
            )
        })
    }
}

/// Severity level for a captured log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

impl LogLevel {
    /// Compact 3-letter tag used in `.appsnap.txt`.
    #[must_use]
    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::Error => "ERR",
            Self::Warn => "WRN",
            Self::Info => "INF",
            Self::Debug => "DBG",
        }
    }
}

/// Single log line from console, pageerror, stdout/stderr, or a tailed file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub level: LogLevel,
    pub source: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// Captured logs section.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LogsSection {
    #[serde(default)]
    pub entries: Vec<LogEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_count: Option<usize>,
    #[serde(default)]
    pub truncated: bool,
}

impl LogsSection {
    #[must_use]
    pub fn effective_total(&self) -> usize {
        self.total_count
            .unwrap_or(self.entries.len())
            .max(self.entries.len())
    }
}

/// Single HTTP/network request captured via CDP or instrumentation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetRequest {
    pub method: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default)]
    pub failed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_preview: Option<String>,
}

impl NetRequest {
    /// Returns `true` if the request failed or returned an HTTP 4xx/5xx status.
    #[must_use]
    pub fn is_failed_or_error(&self) -> bool {
        self.failed || self.error.is_some() || self.status.is_some_and(|code| code >= 400)
    }
}

/// Single local TCP/UDP socket owned by the target process tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketEntry {
    pub proto: String,
    pub state: String,
    pub local: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<String>,
    pub pid: u32,
}

impl SocketEntry {
    #[must_use]
    pub fn is_listening(&self) -> bool {
        self.state.eq_ignore_ascii_case("listen")
    }
}

/// Captured network requests and OS sockets section.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NetworkSection {
    #[serde(default)]
    pub requests: Vec<NetRequest>,
    #[serde(default)]
    pub sockets: Vec<SocketEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_requests: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_sockets: Option<usize>,
    #[serde(default)]
    pub truncated: bool,
}

impl NetworkSection {
    #[must_use]
    pub fn effective_total_requests(&self) -> usize {
        self.total_requests
            .unwrap_or(self.requests.len())
            .max(self.requests.len())
    }

    #[must_use]
    pub fn effective_total_sockets(&self) -> usize {
        self.total_sockets
            .unwrap_or(self.sockets.len())
            .max(self.sockets.len())
    }
}

/// Category of captured storage item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageKind {
    LocalStorage,
    SessionStorage,
    Cookie,
    IndexedDb,
    CacheStorage,
    File,
    SqliteTable,
    Env,
}

impl StorageKind {
    /// Short line prefix tag in `.appsnap.txt`.
    #[must_use]
    pub const fn short_tag(self) -> &'static str {
        match self {
            Self::LocalStorage => "ls",
            Self::SessionStorage => "ss",
            Self::Cookie => "ck",
            Self::IndexedDb => "idb",
            Self::CacheStorage => "cache",
            Self::File => "file",
            Self::SqliteTable => "sql",
            Self::Env => "env",
        }
    }

    /// Label used in the `[storage]` section header count summary.
    #[must_use]
    pub const fn summary_label(self) -> &'static str {
        match self {
            Self::LocalStorage => "localStorage",
            Self::SessionStorage => "sessionStorage",
            Self::Cookie => "cookies",
            Self::IndexedDb => "idb",
            Self::CacheStorage => "cache",
            Self::File => "files",
            Self::SqliteTable => "sqlite",
            Self::Env => "env",
        }
    }
}

/// Single key/value or metadata item from browser or local app storage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageItem {
    pub kind: StorageKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub key: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
}

/// Captured storage section.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StorageSection {
    #[serde(default)]
    pub items: Vec<StorageItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_count: Option<usize>,
    #[serde(default)]
    pub truncated: bool,
}

impl StorageSection {
    #[must_use]
    pub fn effective_total(&self) -> usize {
        self.total_count
            .unwrap_or(self.items.len())
            .max(self.items.len())
    }
}

/// Single point-in-time resource sample aggregated across a target process tree.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcessMetricsSample {
    /// Elapsed milliseconds since sampling began (`0` for a single snapshot sample).
    #[serde(default)]
    pub timestamp_ms: u64,
    /// Number of non-denied processes in the sampled tree (root + descendants).
    #[serde(default)]
    pub process_count: u32,
    /// CPU usage across the process tree in tenths of a percent (`1000` = `100.0%` of one core).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_pct_tenths: Option<u32>,
    /// Resident / working-set memory across the process tree in bytes.
    #[serde(default)]
    pub memory_bytes: u64,
    /// Total open OS handles or file descriptors across the process tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handles: Option<u64>,
    /// Total OS threads across the process tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u32>,
    /// Open TCP/UDP sockets owned by the process tree (ADR-006 filtered).
    #[serde(default)]
    pub open_sockets: u32,
}

/// Minimum or maximum values observed across a `--watch` sampling window.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProcessMetricsExtremes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_pct_tenths: Option<u32>,
    #[serde(default)]
    pub memory_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handles: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u32>,
    #[serde(default)]
    pub open_sockets: u32,
}

/// Category of meaningful resource anomaly detected over time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricsAlertKind {
    MemoryRising,
    CpuPinned,
    CpuRecovered,
    HandlesRising,
    ThreadsRising,
    SocketsRising,
}

impl MetricsAlertKind {
    /// Short lowercase label used in compact text lines.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::MemoryRising => "memory rising",
            Self::CpuPinned => "cpu pinned",
            Self::CpuRecovered => "cpu recovered",
            Self::HandlesRising => "handles rising",
            Self::ThreadsRising => "threads rising",
            Self::SocketsRising => "sockets rising",
        }
    }
}

/// Concise anomaly or meaningful-change line emitted from sampled metrics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsAlert {
    pub kind: MetricsAlertKind,
    #[serde(default)]
    pub timestamp_ms: u64,
    pub message: String,
}

/// Captured process-tree metrics section (`[metrics]`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MetricsSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<ProcessMetricsSample>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<ProcessMetricsExtremes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<ProcessMetricsExtremes>,
    #[serde(default)]
    pub sample_count: usize,
    #[serde(default)]
    pub window_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alerts: Vec<MetricsAlert>,
}

impl MetricsSection {
    /// Returns `true` when no metrics sample or alert was recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.current.is_none() && self.alerts.is_empty()
    }
}

/// Bitmask selecting which sections to collect, render, or diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionMask {
    pub ui: bool,
    pub logs: bool,
    pub network: bool,
    pub storage: bool,
    #[serde(default = "default_true")]
    pub metrics: bool,
}

impl Default for SectionMask {
    fn default() -> Self {
        Self::all()
    }
}

impl SectionMask {
    #[must_use]
    pub const fn all() -> Self {
        Self {
            ui: true,
            logs: true,
            network: true,
            storage: true,
            metrics: true,
        }
    }

    #[must_use]
    pub const fn none() -> Self {
        Self {
            ui: false,
            logs: false,
            network: false,
            storage: false,
            metrics: false,
        }
    }

    #[must_use]
    pub const fn enabled_count(self) -> usize {
        (self.ui as usize)
            + (self.logs as usize)
            + (self.network as usize)
            + (self.storage as usize)
            + (self.metrics as usize)
    }

    /// Parses a comma-separated list such as `"ui,logs"` or `"all"`.
    pub fn from_csv(spec: &str) -> Result<Self, String> {
        let trimmed = spec.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
            return Ok(Self::all());
        }
        let mut mask = Self::none();
        for raw in trimmed.split(',') {
            let token = raw.trim().to_ascii_lowercase();
            match token.as_str() {
                "ui" => mask.ui = true,
                "logs" | "log" => mask.logs = true,
                "network" | "net" => mask.network = true,
                "storage" | "store" => mask.storage = true,
                "metrics" | "metric" => mask.metrics = true,
                "all" => return Ok(Self::all()),
                "" => {}
                other => {
                    return Err(format!(
                        "unknown section `{other}` (expected one of: ui, logs, network, storage, metrics, all)"
                    ));
                }
            }
        }
        if mask.enabled_count() == 0 {
            return Err("at least one section must be enabled".to_string());
        }
        Ok(mask)
    }
}

/// Options controlling how collectors gather state and how it is processed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureOptions {
    pub sections: SectionMask,
    pub watch_ms: u64,
    pub budget_chars: Option<usize>,
    pub redact: bool,
    pub include_bodies: bool,
    pub log_paths: Vec<PathBuf>,
    pub storage_dirs: Vec<PathBuf>,
    pub timeout_ms: u64,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            sections: SectionMask::all(),
            watch_ms: 0,
            budget_chars: Some(DEFAULT_BUDGET_CHARS),
            redact: true,
            include_bodies: false,
            log_paths: Vec::new(),
            storage_dirs: Vec::new(),
            timeout_ms: DEFAULT_TIMEOUT_MS,
        }
    }
}

/// Discoverable target returned by `appsnap targets` / `appsnap_targets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetDescriptor {
    pub id: String,
    pub kind: TargetKind,
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cdp_endpoint: Option<String>,
}

/// Produces a normalized ASCII filename/lookup slug (`[a-z0-9-]`, max 48 chars).
#[must_use]
pub fn slugify(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(48));
    let mut prev_dash = true;
    for ch in input.chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "app".to_string()
    } else {
        out
    }
}
