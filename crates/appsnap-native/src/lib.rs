//! Background-only, read-only native desktop collectors for `appsnap`.
//!
//! Strictly enforces:
//! - **ADR-006:** Refuses inspection of `sing-box.exe`, `singbox-watch.exe`,
//!   `proxy-tray.exe`, and paths under `Tools\sing-box` / `Tools\singbox-watch`
//!   across discovery, target resolution, UIA, logs, sockets, storage, and child
//!   process spawning.
//! - **ADR-008:** Read-only, background-only Windows UI Automation and OS
//!   inspection — never calls `SetForegroundWindow`, never changes focus, never
//!   injects input, and never mutates target files or SQLite databases.

pub mod collector;
pub mod logs;
pub mod metrics;
pub mod network;
pub mod process;
pub mod sqlite;
pub mod storage;
pub mod uia;

pub use appsnap_core::{CaptureOptions, Collector, CollectorError, Snapshot, TargetDescriptor};
pub use collector::{NativeCollector, NativeTarget};
pub use logs::{
    ChildLogBuffer, ChildLogRead, DEFAULT_LOG_TAIL_BYTES, IncrementalFileRead, ManagedChild,
    collect_log_files, collect_log_files_incremental, parse_log_line, read_log_file_incremental,
    spawn_managed_child, spawn_managed_child_with_sinks, tail_log_file,
};
pub use metrics::{
    DEFAULT_METRICS_INTERVAL_MS, FollowMetricsOptions, OsProcessSampler, ProcessTreeSampler,
    collect_metrics_for_pid, collect_metrics_window, compute_watch_step_ms, follow_metrics_for_pid,
    follow_metrics_with_sampler,
};
pub use network::{collect_all_sockets_filtered, collect_sockets_for_pids, filter_sockets};
pub use process::{
    NativeTargetQuery, ProcessInfo, ResolvedNativeTarget, WindowInfo, cdp_endpoint_from_cmdline,
    denied_process_pids, discover_native_targets, extract_remote_debugging_port,
    find_primary_window_for_pid, inspect_process, list_top_level_windows, resolve_native_target,
    resolve_target_pid, resolve_target_str,
};
pub use sqlite::{SqliteSummary, SqliteTableInfo, inspect_sqlite_readonly, is_sqlite_file};
pub use storage::scan_storage_dirs;
pub use uia::{UiaCapture, collect_window_ui};

/// Crate identifier.
pub const CRATE_NAME: &str = "appsnap-native";
