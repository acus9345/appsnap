//! Pure-Rust loopback Chrome DevTools Protocol (CDP) client and `appsnap` collectors.
//!
//! Provides:
//! - Loopback-guarded endpoint parsing ([`CdpEndpoint`], [`is_loopback_host`]).
//! - Pure-Rust HTTP `/json/list` & `/json/version` target discovery
//!   ([`discover_cdp_targets`], [`discover_cdp_targets_with_options`],
//!   [`list_cdp_targets`], [`fetch_cdp_version`], [`resolve_ws_url`]).
//! - Pure-Rust RFC 6455 WebSocket + JSON-RPC 2.0 session ([`WsStream`], [`CdpClient`]).
//! - [`CdpCollector`] implementing [`appsnap_core::Collector`] for `[ui]`,
//!   `[logs]`, `[network]`, and `[storage]`.

pub mod client;
pub mod collector;
pub mod discovery;
pub mod endpoint;
pub mod http;
mod sections;
pub mod ws;

pub use appsnap_core::{CaptureOptions, Collector, CollectorError, Snapshot, TargetDescriptor};
pub use client::{CdpClient, CdpEvent, CdpRpcError};
pub use collector::{CdpCollector, CdpCollectorConfig, CdpLogStream};
pub use discovery::{
    CdpDiscoveryOptions, CdpTargetInfo, CdpVersionInfo, DEFAULT_CDP_PORTS,
    DEFAULT_PROBE_TIMEOUT_MS, ResolvedCdpTarget, discover_cdp_targets,
    discover_cdp_targets_with_options, fetch_cdp_version, list_cdp_targets, resolve_ws_url,
};
pub use endpoint::{CdpEndpoint, EndpointScheme, extract_security_origin, is_loopback_host};
pub use http::{HttpResponse, http_get, http_get_json};
pub use ws::{WsMessage, WsStream, compute_accept_key};

/// Crate identifier retained for workspace integration compatibility.
pub const CRATE_NAME: &str = "appsnap-cdp";
