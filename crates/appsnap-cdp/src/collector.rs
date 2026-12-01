//! `CdpCollector` implementing `appsnap_core::Collector` for `[ui]`, `[logs]`,
//! `[network]`, and `[storage]`.

use std::time::{Duration, Instant};

use appsnap_core::{
    CaptureOptions, Collector, CollectorError, LogEntry, MAX_FRAME_BYTES, Snapshot, TargetKind,
    TargetMeta, check_target_meta,
};
use serde_json::json;

use crate::client::CdpClient;
use crate::discovery::resolve_ws_url_bounded;
use crate::sections::{logs, network, rpc_deadline, storage, ui};

/// Configuration for [`CdpCollector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdpCollectorConfig {
    /// CDP endpoint (`"9222"`, `"127.0.0.1:9222"`, `"http://..."`, or `"ws://..."`).
    pub endpoint: String,
    /// Optional substring matched against page title, URL, or target ID during `/json/list` resolution.
    pub target_query: Option<String>,
    /// Explicitly allow non-loopback CDP endpoints (default: `false`).
    pub allow_remote: bool,
    /// Maximum HTTP/WebSocket frame size accepted in bytes (default: [`MAX_FRAME_BYTES`]).
    pub max_frame_bytes: usize,
}

impl CdpCollectorConfig {
    /// Creates a loopback-only configuration for `endpoint`.
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            target_query: None,
            allow_remote: false,
            max_frame_bytes: MAX_FRAME_BYTES,
        }
    }
}

/// Pure-Rust Chrome DevTools Protocol collector implementing [`Collector`].
#[derive(Debug, Clone)]
pub struct CdpCollector {
    config: CdpCollectorConfig,
}

impl CdpCollector {
    /// Creates a loopback-only CDP collector for the given endpoint (`port`,
    /// `host:port`, `http://...`, or `ws://...`).
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            config: CdpCollectorConfig::new(endpoint),
        }
    }

    /// Creates a collector from an explicit [`CdpCollectorConfig`].
    #[must_use]
    pub fn from_config(config: CdpCollectorConfig) -> Self {
        Self { config }
    }

    /// Filters `/json/list` targets by substring match against title, URL, or ID.
    #[must_use]
    pub fn with_target_query(mut self, query: impl Into<String>) -> Self {
        let q = query.into();
        self.config.target_query = if q.trim().is_empty() { None } else { Some(q) };
        self
    }

    /// Explicitly opts in (or out) of connecting to non-loopback CDP hosts.
    #[must_use]
    pub fn with_allow_remote(mut self, allow_remote: bool) -> Self {
        self.config.allow_remote = allow_remote;
        self
    }

    /// Overrides the maximum accepted HTTP/WebSocket frame size in bytes.
    #[must_use]
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.config.max_frame_bytes = max_frame_bytes.max(1024);
        self
    }

    /// Returns the active collector configuration.
    #[must_use]
    pub fn config(&self) -> &CdpCollectorConfig {
        &self.config
    }
}

impl Collector for CdpCollector {
    fn name(&self) -> &'static str {
        "cdp"
    }

    fn collect(&self, opts: &CaptureOptions, out: &mut Snapshot) -> Result<(), CollectorError> {
        let timeout_ms = opts.timeout_ms.max(1);
        let overall_deadline =
            Instant::now() + Duration::from_millis(timeout_ms.saturating_add(opts.watch_ms));

        // 1. Resolve HTTP/port endpoint to a validated ws:// debugger URL (enforces loopback guard + ADR-006).
        let resolved = resolve_ws_url_bounded(
            &self.config.endpoint,
            self.config.target_query.as_deref(),
            timeout_ms,
            self.config.max_frame_bytes,
            self.config.allow_remote,
        )?;

        if out.target.kind == TargetKind::Native {
            out.target.kind = if out.target.pid.is_some() {
                TargetKind::Hybrid
            } else {
                TargetKind::Cdp
            };
        }
        if out.target.title.is_none() {
            out.target.title = resolved.title.clone();
        }
        if out.target.url.is_none() {
            out.target.url = resolved.url.clone();
        }
        if out.target.label.trim().is_empty() {
            if let Some(title) = resolved.title.as_deref().filter(|s| !s.trim().is_empty()) {
                out.target.label = title.to_string();
            } else if let Some(url) = resolved.url.as_deref().filter(|s| !s.trim().is_empty()) {
                out.target.label = url.to_string();
            }
        }
        check_target_meta(&out.target)?;

        // 2. Establish WebSocket + CDP JSON-RPC 2.0 session.
        let connect_deadline = rpc_deadline(overall_deadline, timeout_ms);
        let mut client = CdpClient::connect_until(
            &resolved.ws_endpoint,
            connect_deadline,
            timeout_ms,
            self.config.max_frame_bytes,
            self.config.allow_remote,
        )?;

        let result = run_session(&mut client, opts, overall_deadline, timeout_ms, out);
        client.close();
        result
    }
}

/// Long-lived CDP WebSocket log stream for `--follow` mode, keeping `Runtime`
/// and `Log` domains enabled and polling incremental console/exception entries.
pub struct CdpLogStream {
    client: CdpClient,
    ws_endpoint: String,
    target_label: String,
    timeout_ms: u64,
    closed: bool,
}

impl CdpLogStream {
    /// Connects to the CDP target described by `config` and enables `Runtime`
    /// and `Log` domains for streaming log collection.
    pub fn connect(config: &CdpCollectorConfig, timeout_ms: u64) -> Result<Self, CollectorError> {
        let effective_timeout = timeout_ms.max(1);
        let deadline = Instant::now() + Duration::from_millis(effective_timeout);

        let resolved = resolve_ws_url_bounded(
            &config.endpoint,
            config.target_query.as_deref(),
            effective_timeout,
            config.max_frame_bytes,
            config.allow_remote,
        )?;

        let label = resolved
            .title
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| resolved.url.as_deref().filter(|s| !s.trim().is_empty()))
            .unwrap_or(&config.endpoint)
            .to_string();

        let meta = TargetMeta {
            label: label.clone(),
            kind: TargetKind::Cdp,
            url: resolved.url.clone(),
            title: resolved.title.clone(),
            ..TargetMeta::default()
        };
        check_target_meta(&meta)?;

        let mut client = CdpClient::connect_until(
            &resolved.ws_endpoint,
            deadline,
            effective_timeout,
            config.max_frame_bytes,
            config.allow_remote,
        )?;

        enable_domain(&mut client, "Runtime.enable", deadline, effective_timeout)?;
        enable_domain(&mut client, "Log.enable", deadline, effective_timeout)?;

        Ok(Self {
            client,
            ws_endpoint: resolved.ws_endpoint.to_url(),
            target_label: label,
            timeout_ms: effective_timeout,
            closed: false,
        })
    }

    /// Stable stream key for cursor persistence (`cdp:<ws_endpoint>`).
    #[must_use]
    pub fn stream_key(&self) -> String {
        format!("cdp:{}", self.ws_endpoint)
    }

    /// Human-readable label for the connected CDP target.
    #[must_use]
    pub fn target_label(&self) -> &str {
        &self.target_label
    }

    /// Returns `true` once the remote WebSocket has closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Polls for new CDP console/log/exception events up to `wait`.
    pub fn poll(&mut self, wait: Duration) -> Result<Vec<LogEntry>, CollectorError> {
        if self.closed {
            return Ok(Vec::new());
        }
        let hard_deadline = Instant::now() + wait + Duration::from_millis(self.timeout_ms.max(100));
        let (events, closed) =
            self.client
                .poll_events_with_status(wait, hard_deadline, self.timeout_ms)?;
        if closed {
            self.closed = true;
        }
        Ok(logs::parse_log_events(&events))
    }

    /// Closes the underlying CDP WebSocket politely.
    pub fn close(self) {
        self.client.close();
    }
}

fn run_session(
    client: &mut CdpClient,
    opts: &CaptureOptions,
    overall_deadline: Instant,
    timeout_ms: u64,
    out: &mut Snapshot,
) -> Result<(), CollectorError> {
    // Enable required CDP domains before the watch window so buffered console/log
    // entries are replayed and live network/log events stream in during watch_ms.
    let need_events = opts.sections.logs || opts.sections.network;
    if opts.sections.logs {
        enable_domain(client, "Runtime.enable", overall_deadline, timeout_ms)?;
        enable_domain(client, "Log.enable", overall_deadline, timeout_ms)?;
    }
    if opts.sections.network {
        enable_domain(client, "Network.enable", overall_deadline, timeout_ms)?;
    }
    if opts.sections.ui {
        enable_domain(client, "Accessibility.enable", overall_deadline, timeout_ms)?;
    }

    // Collect buffered + live events over opts.watch_ms when logs or network are enabled.
    let events = if need_events {
        client.poll_events(
            Duration::from_millis(opts.watch_ms),
            overall_deadline,
            timeout_ms,
        )?
    } else {
        client.drain_events()
    };

    // Refresh TargetMeta (url, title, viewport) and re-check ADR-006 denylist.
    ui::collect_page_meta(client, overall_deadline, timeout_ms, out)?;
    check_target_meta(&out.target)?;

    if opts.sections.ui {
        ui::collect_ui(client, overall_deadline, timeout_ms, out)?;
    }
    if opts.sections.logs {
        logs::collect_logs(&events, out);
    }
    if opts.sections.network {
        network::collect_network(client, &events, opts, overall_deadline, timeout_ms, out)?;
    }
    if opts.sections.storage {
        storage::collect_storage(client, overall_deadline, timeout_ms, out)?;
    }

    Ok(())
}

fn enable_domain(
    client: &mut CdpClient,
    method: &str,
    overall_deadline: Instant,
    timeout_ms: u64,
) -> Result<(), CollectorError> {
    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    match client.call_raw(method, json!({}), deadline, timeout_ms)? {
        Ok(_) => Ok(()),
        Err(_) => {
            // Some minimal CDP targets (e.g. Node/WebView2 subsets) do not implement
            // every domain enable method; degrade gracefully to fallbacks.
            Ok(())
        }
    }
}
