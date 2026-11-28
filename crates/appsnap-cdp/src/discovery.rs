//! Loopback CDP target discovery (`/json/list` & `/json/version`) and target resolution.

use std::collections::HashSet;
use std::thread;

use appsnap_core::{
    CollectorError, MAX_FRAME_BYTES, TargetDescriptor, TargetKind, check_target_descriptor,
    filter_targets,
};
use serde::{Deserialize, Serialize};

use crate::endpoint::{CdpEndpoint, EndpointScheme};
use crate::http::http_get_json;

/// Default local ports probed by `discover_cdp_targets` when no explicit ports
/// are supplied (Chromium, Edge/WebView2, Electron, Tauri, headless Chrome).
pub const DEFAULT_CDP_PORTS: &[u16] = &[9222, 9223, 9229, 9333];

/// Default per-port probe timeout (milliseconds) during target discovery.
pub const DEFAULT_PROBE_TIMEOUT_MS: u64 = 250;

/// Single target entry returned by Chrome DevTools `/json/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpTargetInfo {
    #[serde(default)]
    pub id: String,
    #[serde(rename = "type", default)]
    pub target_type: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(rename = "webSocketDebuggerUrl", default)]
    pub web_socket_debugger_url: Option<String>,
    #[serde(default)]
    pub description: String,
}

/// Browser/runtime metadata returned by Chrome DevTools `/json/version`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdpVersionInfo {
    #[serde(rename = "Browser", default)]
    pub browser: String,
    #[serde(rename = "Protocol-Version", default)]
    pub protocol_version: String,
    #[serde(rename = "User-Agent", default)]
    pub user_agent: String,
    #[serde(rename = "V8-Version", default)]
    pub v8_version: String,
    #[serde(rename = "webSocketDebuggerUrl", default)]
    pub web_socket_debugger_url: Option<String>,
}

/// Options controlling CDP target discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdpDiscoveryOptions {
    /// Local loopback ports to probe (e.g., `9222`, `9223`).
    pub ports: Vec<u16>,
    /// Optional explicit HTTP endpoints to probe (e.g., `"http://127.0.0.1:9222"`).
    pub endpoints: Vec<String>,
    /// Short per-endpoint timeout in milliseconds.
    pub probe_timeout_ms: u64,
    /// Explicitly allow non-loopback endpoints (default: `false`).
    pub allow_remote: bool,
    /// Include worker/service-worker targets in addition to page/webview/app targets.
    pub include_all_types: bool,
    /// Maximum HTTP response body bytes accepted (default: `MAX_FRAME_BYTES`).
    pub max_frame_bytes: usize,
}

impl Default for CdpDiscoveryOptions {
    fn default() -> Self {
        Self {
            ports: DEFAULT_CDP_PORTS.to_vec(),
            endpoints: Vec::new(),
            probe_timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
            allow_remote: false,
            include_all_types: false,
            max_frame_bytes: MAX_FRAME_BYTES,
        }
    }
}

/// Resolved WebSocket debugger URL plus optional metadata from `/json/list` or `/json/version`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedCdpTarget {
    pub ws_endpoint: CdpEndpoint,
    pub title: Option<String>,
    pub url: Option<String>,
    pub target_id: Option<String>,
}

/// Queries `/json/list` on a CDP HTTP endpoint, enforcing loopback-only by default.
pub fn list_cdp_targets(
    endpoint: &str,
    timeout_ms: u64,
    allow_remote: bool,
) -> Result<Vec<CdpTargetInfo>, CollectorError> {
    list_cdp_targets_bounded(endpoint, timeout_ms, MAX_FRAME_BYTES, allow_remote)
}

pub(crate) fn list_cdp_targets_bounded(
    endpoint: &str,
    timeout_ms: u64,
    max_frame_bytes: usize,
    allow_remote: bool,
) -> Result<Vec<CdpTargetInfo>, CollectorError> {
    let parsed = CdpEndpoint::parse(endpoint)?;
    if parsed.scheme != EndpointScheme::Http {
        return Err(CollectorError::Protocol(format!(
            "cannot query /json/list on non-HTTP endpoint `{endpoint}`"
        )));
    }
    parsed.ensure_loopback(allow_remote)?;

    let list_ep = if parsed.path == "/" || parsed.path.is_empty() {
        parsed.with_path("/json/list")
    } else {
        parsed
    };

    let targets: Vec<CdpTargetInfo> =
        http_get_json(&list_ep, timeout_ms.max(1), max_frame_bytes, allow_remote)?;

    for target in &targets {
        if let Some(ws_url) = target.web_socket_debugger_url.as_deref() {
            validate_ws_debugger_url(ws_url, allow_remote)?;
        }
    }

    Ok(targets)
}

/// Queries `/json/version` on a CDP HTTP endpoint, enforcing loopback-only by default.
pub fn fetch_cdp_version(
    endpoint: &str,
    timeout_ms: u64,
    allow_remote: bool,
) -> Result<CdpVersionInfo, CollectorError> {
    fetch_cdp_version_bounded(endpoint, timeout_ms, MAX_FRAME_BYTES, allow_remote)
}

pub(crate) fn fetch_cdp_version_bounded(
    endpoint: &str,
    timeout_ms: u64,
    max_frame_bytes: usize,
    allow_remote: bool,
) -> Result<CdpVersionInfo, CollectorError> {
    let parsed = CdpEndpoint::parse(endpoint)?;
    if parsed.scheme != EndpointScheme::Http {
        return Err(CollectorError::Protocol(format!(
            "cannot query /json/version on non-HTTP endpoint `{endpoint}`"
        )));
    }
    parsed.ensure_loopback(allow_remote)?;

    let version_ep = parsed.with_path("/json/version");
    let info: CdpVersionInfo =
        http_get_json(&version_ep, timeout_ms.max(1), max_frame_bytes, allow_remote)?;

    if let Some(ws_url) = info.web_socket_debugger_url.as_deref() {
        validate_ws_debugger_url(ws_url, allow_remote)?;
    }

    Ok(info)
}

/// Probes local loopback CDP ports with a short timeout and returns discovered
/// targets filtered through `appsnap_core::filter_targets` (ADR-006 denylist).
///
/// Pass an empty `ports` slice to probe [`DEFAULT_CDP_PORTS`]. Pass `0` for
/// `probe_timeout_ms` to use [`DEFAULT_PROBE_TIMEOUT_MS`].
#[must_use]
pub fn discover_cdp_targets(ports: &[u16], probe_timeout_ms: u64) -> Vec<TargetDescriptor> {
    let opts = CdpDiscoveryOptions {
        ports: if ports.is_empty() {
            DEFAULT_CDP_PORTS.to_vec()
        } else {
            ports.to_vec()
        },
        probe_timeout_ms: if probe_timeout_ms == 0 {
            DEFAULT_PROBE_TIMEOUT_MS
        } else {
            probe_timeout_ms
        },
        ..CdpDiscoveryOptions::default()
    };
    discover_cdp_targets_with_options(&opts)
}

/// Discovers CDP targets across configured ports and endpoints, filtered through
/// `appsnap_core::filter_targets`.
#[must_use]
pub fn discover_cdp_targets_with_options(opts: &CdpDiscoveryOptions) -> Vec<TargetDescriptor> {
    let mut candidates: Vec<String> = Vec::new();
    let mut seen_candidates: HashSet<String> = HashSet::new();

    for &port in &opts.ports {
        if port == 0 {
            continue;
        }
        let ep = format!("http://127.0.0.1:{port}");
        if seen_candidates.insert(ep.clone()) {
            candidates.push(ep);
        }
    }
    for ep in &opts.endpoints {
        let trimmed = ep.trim();
        if !trimmed.is_empty() && seen_candidates.insert(trimmed.to_string()) {
            candidates.push(trimmed.to_string());
        }
    }

    if candidates.is_empty() {
        return Vec::new();
    }

    let timeout_ms = opts.probe_timeout_ms.max(1);
    let allow_remote = opts.allow_remote;
    let include_all = opts.include_all_types;
    let max_frame_bytes = opts.max_frame_bytes;

    // Probe endpoints concurrently so unreachable loopback ports don't accumulate latency.
    let mut handles = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        handles.push(thread::spawn(move || {
            probe_single_endpoint(
                &candidate,
                timeout_ms,
                max_frame_bytes,
                allow_remote,
                include_all,
            )
        }));
    }

    let mut raw_targets = Vec::new();
    let mut seen_ws = HashSet::new();
    for handle in handles {
        if let Ok(found) = handle.join() {
            for desc in found {
                let dedup_key = desc
                    .cdp_endpoint
                    .clone()
                    .unwrap_or_else(|| desc.id.clone());
                if seen_ws.insert(dedup_key) {
                    raw_targets.push(desc);
                }
            }
        }
    }

    filter_targets(raw_targets)
}

/// Resolves an HTTP, `host:port`, port, or direct `ws://` endpoint into a concrete
/// WebSocket debugger endpoint, enforcing the loopback guard and ADR-006 denylist.
pub fn resolve_ws_url(
    endpoint: &str,
    query: Option<&str>,
    timeout_ms: u64,
    allow_remote: bool,
) -> Result<ResolvedCdpTarget, CollectorError> {
    resolve_ws_url_bounded(endpoint, query, timeout_ms, MAX_FRAME_BYTES, allow_remote)
}

pub(crate) fn resolve_ws_url_bounded(
    endpoint: &str,
    query: Option<&str>,
    timeout_ms: u64,
    max_frame_bytes: usize,
    allow_remote: bool,
) -> Result<ResolvedCdpTarget, CollectorError> {
    let parsed = CdpEndpoint::parse(endpoint)?;
    parsed.ensure_loopback(allow_remote)?;

    if parsed.scheme == EndpointScheme::Ws {
        if appsnap_core::is_denied_text(&parsed.path) {
            return Err(CollectorError::DeniedTarget {
                target: parsed.to_url(),
                reason: "protected by ADR-006 proxy denylist".to_string(),
            });
        }
        return Ok(ResolvedCdpTarget {
            ws_endpoint: parsed,
            title: None,
            url: None,
            target_id: None,
        });
    }

    let targets = list_cdp_targets_bounded(endpoint, timeout_ms, max_frame_bytes, allow_remote)?;

    let query_lower = query
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_ascii_lowercase);

    let inspectable: Vec<&CdpTargetInfo> = targets
        .iter()
        .filter(|t| t.web_socket_debugger_url.is_some())
        .collect();

    let chosen = if let Some(q) = query_lower.as_deref() {
        inspectable
            .iter()
            .copied()
            .find(|t| {
                t.id.to_ascii_lowercase().contains(q)
                    || t.title.to_ascii_lowercase().contains(q)
                    || t.url.to_ascii_lowercase().contains(q)
            })
            .ok_or_else(|| {
                CollectorError::TargetNotFound(format!(
                    "no CDP target matching `{q}` at `{endpoint}`"
                ))
            })?
    } else if let Some(page) = inspectable
        .iter()
        .copied()
        .find(|t| is_preferred_target_type(&t.target_type))
    {
        page
    } else if let Some(any) = inspectable.first().copied() {
        any
    } else {
        // Fallback to browser-level debugger URL via /json/version
        let version =
            fetch_cdp_version_bounded(endpoint, timeout_ms, max_frame_bytes, allow_remote)?;
        let ws_raw = version.web_socket_debugger_url.ok_or_else(|| {
            CollectorError::TargetNotFound(format!(
                "no inspectable CDP targets or browser webSocketDebuggerUrl at `{endpoint}`"
            ))
        })?;
        let ws_ep = validate_ws_debugger_url(&ws_raw, allow_remote)?;
        let desc = TargetDescriptor {
            id: format!("cdp:{}", parsed.host_header()),
            kind: TargetKind::Cdp,
            title: version.browser.clone(),
            detail: parsed.base_http_url(),
            pid: None,
            cdp_endpoint: Some(ws_ep.to_url()),
        };
        check_target_descriptor(&desc)?;
        return Ok(ResolvedCdpTarget {
            ws_endpoint: ws_ep,
            title: (!version.browser.is_empty()).then_some(version.browser),
            url: None,
            target_id: None,
        });
    };

    let ws_raw = chosen.web_socket_debugger_url.as_deref().ok_or_else(|| {
        CollectorError::TargetNotFound(format!("CDP target `{}` has no debugger URL", chosen.id))
    })?;
    let ws_ep = validate_ws_debugger_url(ws_raw, allow_remote)?;

    let desc = target_info_to_descriptor(chosen, &ws_ep);
    check_target_descriptor(&desc)?;

    Ok(ResolvedCdpTarget {
        ws_endpoint: ws_ep,
        title: (!chosen.title.is_empty()).then(|| chosen.title.clone()),
        url: (!chosen.url.is_empty()).then(|| chosen.url.clone()),
        target_id: (!chosen.id.is_empty()).then(|| chosen.id.clone()),
    })
}

fn probe_single_endpoint(
    endpoint: &str,
    timeout_ms: u64,
    max_frame_bytes: usize,
    allow_remote: bool,
    include_all_types: bool,
) -> Vec<TargetDescriptor> {
    let mut out = Vec::new();
    match list_cdp_targets_bounded(endpoint, timeout_ms, max_frame_bytes, allow_remote) {
        Ok(targets) => {
            for target in &targets {
                if !include_all_types && !is_preferred_target_type(&target.target_type) {
                    continue;
                }
                let Some(ws_raw) = target.web_socket_debugger_url.as_deref() else {
                    continue;
                };
                let Ok(ws_ep) = validate_ws_debugger_url(ws_raw, allow_remote) else {
                    continue;
                };
                out.push(target_info_to_descriptor(target, &ws_ep));
            }
            if out.is_empty() {
                if let Ok(version) =
                    fetch_cdp_version_bounded(endpoint, timeout_ms, max_frame_bytes, allow_remote)
                {
                    if let Some(ws_raw) = version.web_socket_debugger_url.as_deref() {
                        if let Ok(ws_ep) = validate_ws_debugger_url(ws_raw, allow_remote) {
                            let title = if version.browser.is_empty() {
                                format!("CDP ({endpoint})")
                            } else {
                                version.browser
                            };
                            out.push(TargetDescriptor {
                                id: format!("cdp:{endpoint}"),
                                kind: TargetKind::Cdp,
                                title,
                                detail: endpoint.to_string(),
                                pid: None,
                                cdp_endpoint: Some(ws_ep.to_url()),
                            });
                        }
                    }
                }
            }
        }
        Err(_) => {
            // Port is not serving CDP or timed out during discovery probe.
        }
    }
    out
}

fn target_info_to_descriptor(target: &CdpTargetInfo, ws_ep: &CdpEndpoint) -> TargetDescriptor {
    let id = if target.id.is_empty() {
        format!("cdp:{}", ws_ep.to_url())
    } else {
        format!("cdp:{}", target.id)
    };
    let title = if !target.title.is_empty() {
        target.title.clone()
    } else if !target.url.is_empty() {
        target.url.clone()
    } else {
        id.clone()
    };
    let detail = if !target.url.is_empty() {
        target.url.clone()
    } else if !target.target_type.is_empty() {
        target.target_type.clone()
    } else {
        ws_ep.to_url()
    };
    TargetDescriptor {
        id,
        kind: TargetKind::Cdp,
        title,
        detail,
        pid: None,
        cdp_endpoint: Some(ws_ep.to_url()),
    }
}

fn is_preferred_target_type(target_type: &str) -> bool {
    matches!(
        target_type.to_ascii_lowercase().as_str(),
        "" | "page" | "webview" | "app" | "iframe"
    )
}

fn validate_ws_debugger_url(raw: &str, allow_remote: bool) -> Result<CdpEndpoint, CollectorError> {
    let ep = CdpEndpoint::parse(raw)?;
    if ep.scheme != EndpointScheme::Ws {
        return Err(CollectorError::Protocol(format!(
            "expected ws:// debugger URL from CDP discovery, got `{raw}`"
        )));
    }
    ep.ensure_loopback(allow_remote)?;
    Ok(ep)
}
