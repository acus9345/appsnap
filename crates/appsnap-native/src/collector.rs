//! `NativeCollector` implementing `appsnap_core::Collector` for Windows UIA,
//! process metadata, log files + child stdout/stderr buffers, active TCP/UDP
//! sockets, and read-only app storage / SQLite inspection.

use appsnap_core::denylist::{check_path, check_target_meta, is_denied_text};
use appsnap_core::{
    CaptureOptions, Collector, CollectorError, MAX_LOG_ENTRIES, MAX_NETWORK_ENTRIES,
    MAX_STORAGE_ITEMS, Snapshot, TargetKind,
};

use crate::logs::{ChildLogBuffer, collect_log_files};
use crate::metrics::{DEFAULT_METRICS_INTERVAL_MS, collect_metrics_for_pid};
use crate::network::collect_sockets_for_pids;
use crate::process::{
    NativeTargetQuery, ResolvedNativeTarget, check_process_info, resolve_native_target,
};
use crate::storage::scan_storage_dirs;
use crate::uia::collect_window_ui;

/// Target specification accepted by [`NativeCollector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeTarget {
    /// Already-resolved native process/window.
    Resolved(ResolvedNativeTarget),
    /// Resolve by OS PID on `collect`.
    Pid(u32),
    /// Resolve by title, exe name, or auto selector on `collect`.
    Query(NativeTargetQuery),
    /// No attached OS process (collects only `log_paths`, `storage_dirs`, and
    /// optional `ChildLogBuffer`).
    None { label: String },
}

/// Read-only, background-only native Windows collector.
#[derive(Debug, Clone)]
pub struct NativeCollector {
    target: NativeTarget,
    child_logs: Option<ChildLogBuffer>,
    extra_pids: Vec<u32>,
    skip_uia: bool,
}

impl NativeCollector {
    /// Creates a collector for an already-resolved native target.
    #[must_use]
    pub fn from_resolved(target: ResolvedNativeTarget) -> Self {
        Self {
            target: NativeTarget::Resolved(target),
            child_logs: None,
            extra_pids: Vec::new(),
            skip_uia: false,
        }
    }

    /// Creates a collector that resolves `pid` when `collect` runs.
    #[must_use]
    pub fn for_pid(pid: u32) -> Self {
        Self {
            target: NativeTarget::Pid(pid),
            child_logs: None,
            extra_pids: Vec::new(),
            skip_uia: false,
        }
    }

    /// Creates a collector that resolves `query` when `collect` runs.
    #[must_use]
    pub fn for_query(query: NativeTargetQuery) -> Self {
        Self {
            target: NativeTarget::Query(query),
            child_logs: None,
            extra_pids: Vec::new(),
            skip_uia: false,
        }
    }

    /// Creates a collector without an attached window/PID (useful for log-file,
    /// storage-dir, or child-stdout captures).
    #[must_use]
    pub fn for_logs_and_storage(label: impl Into<String>) -> Self {
        Self {
            target: NativeTarget::None {
                label: label.into(),
            },
            child_logs: None,
            extra_pids: Vec::new(),
            skip_uia: true,
        }
    }

    /// Attaches a `ChildLogBuffer` (e.g., from `appsnap run`) so captured
    /// stdout/stderr lines are merged into `[logs]`.
    #[must_use]
    pub fn with_child_logs(mut self, buffer: ChildLogBuffer) -> Self {
        self.child_logs = Some(buffer);
        self
    }

    /// Adds extra PIDs to include in socket collection (still subject to
    /// ADR-006 filtering).
    #[must_use]
    pub fn with_extra_pids(mut self, pids: Vec<u32>) -> Self {
        self.extra_pids = pids;
        self
    }

    /// Disables UIA tree collection (useful in hybrid `cdp+native` mode where
    /// `CdpCollector` already populates `[ui]`).
    #[must_use]
    pub fn skip_uia(mut self, skip: bool) -> Self {
        self.skip_uia = skip;
        self
    }

    fn resolve_target(&self) -> Result<Option<ResolvedNativeTarget>, CollectorError> {
        match &self.target {
            NativeTarget::Resolved(resolved) => {
                check_process_info(&resolved.process)?;
                if let Some(title) = resolved.title.as_deref()
                    && is_denied_text(title)
                {
                    return Err(CollectorError::DeniedTarget {
                        target: title.to_string(),
                        reason: "protected by ADR-006 proxy denylist".to_string(),
                    });
                }
                Ok(Some(resolved.clone()))
            }
            NativeTarget::Pid(pid) => {
                resolve_native_target(&NativeTargetQuery::ByPid(*pid)).map(Some)
            }
            NativeTarget::Query(q) => resolve_native_target(q).map(Some),
            NativeTarget::None { label } => {
                if is_denied_text(label) {
                    return Err(CollectorError::DeniedTarget {
                        target: label.clone(),
                        reason: "protected by ADR-006 proxy denylist".to_string(),
                    });
                }
                Ok(None)
            }
        }
    }
}

impl Collector for NativeCollector {
    fn name(&self) -> &'static str {
        "native"
    }

    fn collect(&self, opts: &CaptureOptions, out: &mut Snapshot) -> Result<(), CollectorError> {
        // 1. Mandatory ADR-006 guardrails before touching any OS resource.
        check_target_meta(&out.target)?;
        for path in &opts.log_paths {
            check_path(path)?;
        }
        for dir in &opts.storage_dirs {
            check_path(dir)?;
        }

        let resolved = self.resolve_target()?;

        // 2. Populate / merge TargetMeta without overwriting richer CDP fields.
        if let Some(ref target) = resolved {
            let meta = target.to_target_meta();
            if out.target.label.trim().is_empty() {
                out.target.label = meta.label;
            }
            if out.target.kind == TargetKind::Native && meta.kind == TargetKind::Hybrid {
                out.target.kind = TargetKind::Hybrid;
            }
            if out.target.pid.is_none() {
                out.target.pid = meta.pid;
            }
            if out.target.exe.is_none() {
                out.target.exe = meta.exe;
            }
            if out.target.title.is_none() {
                out.target.title = meta.title;
            }
            if out.target.viewport.is_none() {
                out.target.viewport = meta.viewport;
            }
            if out.target.memory_bytes.is_none() {
                out.target.memory_bytes = meta.memory_bytes;
            }
            for (k, v) in meta.extra {
                out.target.extra.entry(k).or_insert(v);
            }
        } else if let NativeTarget::None { label } = &self.target
            && out.target.label.trim().is_empty()
        {
            out.target.label = label.clone();
        }

        // Re-verify merged metadata against ADR-006.
        check_target_meta(&out.target)?;

        // 3. [ui] Background read-only UIA tree (ADR-008).
        if opts.sections.ui && !self.skip_uia {
            if let Some(hwnd) = resolved.as_ref().and_then(|r| r.hwnd) {
                match collect_window_ui(hwnd, opts.timeout_ms) {
                    Ok(capture) => {
                        let prior_total = out.ui.effective_total();
                        let added_total = capture.section.effective_total();
                        out.ui.nodes.extend(capture.section.nodes);
                        out.ui.total_count = Some(prior_total.saturating_add(added_total));
                        out.ui.truncated |= capture.section.truncated;
                        if out.target.focus_ref.is_none() {
                            out.target.focus_ref = capture.focus_ref;
                        }
                    }
                    Err(err @ CollectorError::DeniedTarget { .. }) => return Err(err),
                    Err(err) => {
                        out.warnings
                            .push(format!("native UIA capture skipped: {err}"));
                    }
                }
            } else if resolved.is_some() {
                out.warnings.push(
                    "native target has no visible top-level window for UIA capture".to_string(),
                );
            }
        }

        // 4. [logs] Child stdout/stderr ring buffer + tailed log files.
        if opts.sections.logs {
            if let Some(ref child_logs) = self.child_logs {
                child_logs.copy_into(&mut out.logs);
            }
            if !opts.log_paths.is_empty() {
                let (entries, total, truncated) =
                    collect_log_files(&opts.log_paths, MAX_LOG_ENTRIES)?;
                let prior_total = out.logs.effective_total();
                out.logs.entries.extend(entries);
                out.logs.total_count = Some(prior_total.saturating_add(total));
                out.logs.truncated |= truncated;
            }
        }

        // 5. [network] Active TCP/UDP sockets for target + child PIDs.
        if opts.sections.network {
            let mut pids: Vec<u32> = resolved
                .as_ref()
                .map(ResolvedNativeTarget::pid_tree)
                .unwrap_or_default();
            for &extra_pid in &self.extra_pids {
                if !pids.contains(&extra_pid) {
                    pids.push(extra_pid);
                }
            }
            if !pids.is_empty() {
                match collect_sockets_for_pids(&pids) {
                    Ok(sockets) => {
                        let count = sockets.len();
                        let prior = out.network.effective_total_sockets();
                        out.network.sockets.extend(sockets);
                        out.network.total_sockets = Some(prior.saturating_add(count));
                        if out.network.sockets.len() > MAX_NETWORK_ENTRIES {
                            out.network.sockets.truncate(MAX_NETWORK_ENTRIES);
                            out.network.truncated = true;
                        }
                    }
                    Err(err @ CollectorError::DeniedTarget { .. }) => return Err(err),
                    Err(err) => {
                        out.warnings
                            .push(format!("native socket scan skipped: {err}"));
                    }
                }
            }
        }

        // 6. [storage] Bounded read-only directory & SQLite inspector.
        if opts.sections.storage && !opts.storage_dirs.is_empty() {
            let (items, total, truncated) =
                scan_storage_dirs(&opts.storage_dirs, MAX_STORAGE_ITEMS)?;
            let prior_total = out.storage.effective_total();
            out.storage.items.extend(items);
            out.storage.total_count = Some(prior_total.saturating_add(total));
            out.storage.truncated |= truncated;
        }

        // 7. [metrics] Read-only process-tree CPU, memory, handles, threads, and sockets.
        if opts.sections.metrics
            && let Some(ref target) = resolved
        {
            match collect_metrics_for_pid(
                target.pid,
                &self.extra_pids,
                opts.watch_ms,
                DEFAULT_METRICS_INTERVAL_MS,
            ) {
                Ok(section) => {
                    if out.target.memory_bytes.is_none() {
                        out.target.memory_bytes = section.current.as_ref().map(|c| c.memory_bytes);
                    }
                    out.metrics = section;
                }
                Err(err @ CollectorError::DeniedTarget { .. }) => return Err(err),
                Err(err) => {
                    out.warnings
                        .push(format!("native metrics capture skipped: {err}"));
                }
            }
        }

        Ok(())
    }
}
