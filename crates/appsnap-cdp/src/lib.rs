//! Pure-Rust loopback CDP collector crate (implemented in S2).

pub use appsnap_core::{CaptureOptions, Collector, CollectorError, Snapshot, TargetDescriptor};

/// Stub placeholder version tag until S2 implements the CDP client.
pub const CRATE_NAME: &str = "appsnap-cdp";
