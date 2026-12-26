//! Core intermediate representation (IR), collector contract, safety guardrails
//! (ADR-006 denylist and default-on secret redaction), compact budgeted text
//! renderer, structured diff engine, and local snapshot store for `appsnap`.

pub mod collector;
pub mod denylist;
pub mod diff;
pub mod log_group;
pub mod logs;
pub mod metrics;
pub mod model;
pub mod redact;
pub mod render;
pub mod store;

pub use collector::{Collector, CollectorError, run_collectors};
pub use denylist::{
    check_path, check_process, check_target_descriptor, check_target_meta, filter_targets,
    is_denied_descriptor, is_denied_path, is_denied_process_name, is_denied_text,
};
pub use diff::{
    DiffKind, DiffLine, SnapshotDiff, diff_snapshots, diff_snapshots_compact, diff_text_lines,
    render_diff,
};
pub use log_group::{LogGroup, format_log_group, group_log_entries, normalize_log_message};
pub use logs::{
    AgentCursorFile, CURSOR_SCHEMA_VERSION, DEFAULT_AGENT_ID, FILE_CURSOR_SAMPLE_BYTES,
    FileCursorState, LogBatch, LogCursorStore, StreamCursorState, enforce_logs_cap, fnv1a_64,
    log_entry_fingerprint, longest_suffix_prefix_overlap, normalize_cursor_path_key,
    sanitize_agent_id,
};
pub use metrics::{
    MetricsAggregator, MetricsFollowConfig, MetricsFollowTracker, format_duration_ms,
    format_metrics_alert_line, format_sample_summary,
};
pub use model::{
    CaptureOptions, DEFAULT_BUDGET_CHARS, DEFAULT_TIMEOUT_MS, LogEntry, LogLevel, LogsSection,
    MAX_FRAME_BYTES, MAX_LOG_ENTRIES, MAX_NETWORK_ENTRIES, MAX_STORAGE_ITEMS, MAX_UI_NODES,
    MAX_VALUE_RENDER_CHARS, MetricsAlert, MetricsAlertKind, MetricsSection, NetRequest,
    NetworkSection, ProcessMetricsExtremes, ProcessMetricsSample, SCHEMA_VERSION, SectionMask,
    Snapshot, SocketEntry, StorageItem, StorageKind, StorageSection, TargetDescriptor, TargetKind,
    TargetMeta, UiNode, UiSection, slugify,
};
pub use redact::{
    classify_secret_value, is_sensitive_header, is_sensitive_key, redact_key_value,
    redact_log_entry, redact_logs_section, redact_snapshot, redact_text, redact_url,
};
pub use render::{
    RenderOptions, format_bytes, format_log_line, render_json, render_logs_text,
    render_logs_text_with_warning, render_text, render_text_like, select_budgeted_log_indices,
};
pub use store::{
    Clock, DEFAULT_GC_MAX_AGE_DAYS, DEFAULT_GC_MAX_BYTES, FixedClock, GcPolicy, GcReport,
    HistoryEntry, SavedSnapshot, SnapshotStore, StoreError, SystemClock,
};
