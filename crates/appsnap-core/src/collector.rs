//! Collector trait, error types, and canonical capture pipeline.

use thiserror::Error;

use crate::denylist;
use crate::model::{CaptureOptions, Snapshot};
use crate::redact;

/// Errors returned by snapshot collectors or the capture pipeline.
#[derive(Debug, Error)]
pub enum CollectorError {
    #[error("refused to inspect ADR-006 denied target `{target}`: {reason}")]
    DeniedTarget { target: String, reason: String },

    #[error("target not found: {0}")]
    TargetNotFound(String),

    #[error("collector `{collector}` timed out after {timeout_ms}ms")]
    Timeout { collector: String, timeout_ms: u64 },

    #[error("connection failed: {0}")]
    Connection(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("unsupported operation: {0}")]
    Unsupported(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Other(String),
}

/// Uniform interface implemented by CDP, native Windows, and mock collectors.
pub trait Collector: Send + Sync {
    /// Short, stable collector identifier (e.g., `"cdp"`, `"native-uia"`).
    fn name(&self) -> &'static str;

    /// Populates the enabled sections of `out` according to `opts`.
    fn collect(&self, opts: &CaptureOptions, out: &mut Snapshot) -> Result<(), CollectorError>;
}

/// Runs one or more collectors into `snapshot` with mandatory ADR-006 denylist
/// checks, hard section caps, and default-on secret redaction.
///
/// - Any `CollectorError::DeniedTarget` aborts immediately and clears collected
///   data from `snapshot`.
/// - Non-denylist errors from an individual collector are recorded as warnings
///   when other collectors succeed; if every collector fails, the last error is
///   returned.
pub fn run_collectors(
    collectors: &[&dyn Collector],
    opts: &CaptureOptions,
    snapshot: &mut Snapshot,
) -> Result<(), CollectorError> {
    denylist::check_target_meta(&snapshot.target)?;
    for path in &opts.log_paths {
        denylist::check_path(path)?;
    }
    for path in &opts.storage_dirs {
        denylist::check_path(path)?;
    }

    let mut successes = 0usize;
    let mut last_err: Option<CollectorError> = None;

    for collector in collectors {
        match collector.collect(opts, snapshot) {
            Ok(()) => {
                successes += 1;
            }
            Err(err @ CollectorError::DeniedTarget { .. }) => {
                clear_snapshot_payload(snapshot);
                return Err(err);
            }
            Err(err) => {
                snapshot
                    .warnings
                    .push(format!("collector `{}` failed: {err}", collector.name()));
                last_err = Some(err);
            }
        }
    }

    // Re-check target metadata in case a collector resolved exe/title/label from a PID.
    if let Err(err) = denylist::check_target_meta(&snapshot.target) {
        clear_snapshot_payload(snapshot);
        return Err(err);
    }

    if !collectors.is_empty() && successes == 0 {
        if let Some(err) = last_err {
            return Err(err);
        }
    }

    snapshot.enforce_caps();

    if opts.redact {
        redact::redact_snapshot(snapshot);
    } else {
        snapshot.redacted = false;
    }

    Ok(())
}

fn clear_snapshot_payload(snapshot: &mut Snapshot) {
    snapshot.ui.nodes.clear();
    snapshot.logs.entries.clear();
    snapshot.network.requests.clear();
    snapshot.network.sockets.clear();
    snapshot.storage.items.clear();
    snapshot.metrics = crate::model::MetricsSection::default();
}
