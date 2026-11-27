//! Background-only, read-only native desktop collector crate (implemented in S3).

pub use appsnap_core::{CaptureOptions, Collector, CollectorError, Snapshot, TargetDescriptor};

/// Stub placeholder version tag until S3 implements native Windows collectors.
pub const CRATE_NAME: &str = "appsnap-native";
