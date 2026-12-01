//! Shared hybrid target router (`cdp`, `native`, `cdp+native`, and log/storage-only)
//! implementing [`appsnap_mcp::McpBackend`] for both the CLI and MCP server.

use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;

use appsnap_cdp::{
    CdpCollector, CdpCollectorConfig, CdpEndpoint, CdpLogStream, DEFAULT_CDP_PORTS,
    DEFAULT_PROBE_TIMEOUT_MS, discover_cdp_targets,
};
use appsnap_core::{
    CaptureOptions, Collector, CollectorError, LogBatch, LogCursorStore, LogsSection,
    MAX_LOG_ENTRIES, MetricsSection, Snapshot, SnapshotStore, StreamCursorState, TargetDescriptor,
    TargetKind, TargetMeta, denylist, enforce_logs_cap, filter_targets, redact_logs_section,
    redact_text, run_collectors,
};
use appsnap_mcp::{CaptureRequest, LogsRequest, McpBackend};
use appsnap_native::{
    ChildLogBuffer, NativeCollector, ResolvedNativeTarget, collect_log_files_incremental,
    discover_native_targets, list_top_level_windows, resolve_target_pid, resolve_target_str,
};

/// Parameters for capturing a [`appsnap_native::ManagedChild`] spawned by `appsnap run`.
pub struct ManagedChildCapture<'a> {
    pub program: &'a str,
    pub child_pid: u32,
    pub alive: bool,
    pub exit_code: Option<i32>,
    pub cdp_endpoint: Option<&'a str>,
    pub allow_remote_cdp: bool,
    pub child_logs: ChildLogBuffer,
    pub metrics: Option<MetricsSection>,
    pub options: &'a CaptureOptions,
}

/// Production `appsnap` backend wiring `appsnap-cdp` and `appsnap-native`
/// behind a unified ADR-006/redaction-enforcing hybrid target router.
#[derive(Debug, Clone)]
pub struct AppSnapBackend {
    probe_timeout_ms: u64,
}

impl Default for AppSnapBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl AppSnapBackend {
    /// Creates a new backend with default local CDP discovery probe timeout.
    #[must_use]
    pub fn new() -> Self {
        Self {
            probe_timeout_ms: DEFAULT_PROBE_TIMEOUT_MS,
        }
    }

    /// Overrides the per-port CDP discovery probe timeout in milliseconds.
    #[must_use]
    pub fn with_probe_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.probe_timeout_ms = timeout_ms.max(1);
        self
    }

    /// Lists discoverable CDP and native targets with ADR-006 filtering.
    pub fn discover_targets(
        &self,
        cdp_ports: &[u16],
    ) -> Result<Vec<TargetDescriptor>, CollectorError> {
        let native_targets = match discover_native_targets() {
            Ok(targets) => targets,
            Err(err @ CollectorError::DeniedTarget { .. }) => return Err(err),
            Err(_) => Vec::new(),
        };

        let mut ports_to_probe: Vec<u16> = if cdp_ports.is_empty() {
            DEFAULT_CDP_PORTS.to_vec()
        } else {
            cdp_ports.to_vec()
        };

        // Include any loopback CDP ports discovered from running hybrid native processes.
        for nt in &native_targets {
            if let Some(ep) = nt.cdp_endpoint.as_deref()
                && let Ok(parsed) = CdpEndpoint::parse(ep)
                && !ports_to_probe.contains(&parsed.port)
            {
                ports_to_probe.push(parsed.port);
            }
        }

        let cdp_targets = discover_cdp_targets(&ports_to_probe, self.probe_timeout_ms);

        let mut combined = Vec::with_capacity(cdp_targets.len() + native_targets.len());
        let mut seen_ids = HashSet::new();
        for desc in cdp_targets.into_iter().chain(native_targets) {
            if seen_ids.insert(desc.id.clone()) {
                combined.push(desc);
            }
        }

        Ok(filter_targets(combined))
    }

    /// Captures a [`Snapshot`] for a `appsnap run` child process (live or exited),
    /// routing through `appsnap_core::run_collectors` for uniform ADR-006 checks,
    /// caps, and default-on redaction.
    pub fn capture_managed_child(
        &self,
        params: ManagedChildCapture<'_>,
    ) -> Result<Snapshot, CollectorError> {
        let ManagedChildCapture {
            program,
            child_pid,
            alive,
            exit_code,
            cdp_endpoint,
            allow_remote_cdp,
            child_logs,
            metrics,
            options,
        } = params;

        check_pre_capture_denylist(Some(program), cdp_endpoint, options)?;

        let label = display_program_label(program);
        let resolved_live = if alive {
            match resolve_target_pid(child_pid) {
                Ok(r) => Some(r),
                Err(err @ CollectorError::DeniedTarget { .. }) => return Err(err),
                Err(_) => None,
            }
        } else {
            None
        };

        let effective_cdp = cdp_endpoint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| resolved_live.as_ref().and_then(|r| r.cdp_endpoint.clone()));

        let mut meta = if let Some(ref resolved) = resolved_live {
            let mut m = resolved.to_target_meta();
            if effective_cdp.is_some() {
                m.kind = TargetKind::Hybrid;
                // Let CdpCollector populate page title/viewport first when available.
                m.title = None;
                m.viewport = None;
            }
            m
        } else {
            TargetMeta {
                label: label.clone(),
                kind: if effective_cdp.is_some() {
                    TargetKind::Hybrid
                } else {
                    TargetKind::Native
                },
                pid: Some(child_pid),
                exe: Some(program.to_string()),
                ..TargetMeta::default()
            }
        };

        if let Some(code) = exit_code {
            meta.extra.insert("exit_code".to_string(), code.to_string());
        } else if alive {
            meta.extra
                .insert("state".to_string(), "running_at_capture".to_string());
        }

        let mut snapshot = Snapshot::now(meta);

        let native_collector = if let Some(resolved) = resolved_live {
            NativeCollector::from_resolved(resolved)
                .with_child_logs(child_logs)
                .skip_uia(effective_cdp.is_some())
        } else {
            NativeCollector::for_logs_and_storage(label).with_child_logs(child_logs)
        };

        let pre_sampled = if options.sections.metrics {
            metrics.filter(|m| !m.is_empty())
        } else {
            None
        };
        let mut collector_opts = options.clone();
        if pre_sampled.is_some() {
            // Avoid a redundant OS metrics poll when `cmd_run --watch` already sampled the window.
            collector_opts.sections.metrics = false;
        }

        if let Some(ep) = effective_cdp {
            let cdp_collector = CdpCollector::new(ep).with_allow_remote(allow_remote_cdp);
            let collectors: [&dyn Collector; 2] = [&cdp_collector, &native_collector];
            run_collectors(&collectors, &collector_opts, &mut snapshot)?;
        } else {
            let collectors: [&dyn Collector; 1] = [&native_collector];
            run_collectors(&collectors, &collector_opts, &mut snapshot)?;
        }

        if let Some(mut pre_sampled) = pre_sampled {
            if options.redact {
                for alert in &mut pre_sampled.alerts {
                    alert.message = redact_text(&alert.message);
                }
            }
            if let Some(cur) = &pre_sampled.current
                && snapshot.target.memory_bytes.is_none()
            {
                snapshot.target.memory_bytes = Some(cur.memory_bytes);
            }
            snapshot.metrics = pre_sampled;
        }

        Ok(snapshot)
    }
}

/// Resolves a native process target for `appsnap metrics`, enforcing ADR-006.
pub fn resolve_metrics_target(
    target: Option<&str>,
    pid: Option<u32>,
) -> Result<ResolvedNativeTarget, CollectorError> {
    let target_str = target.map(str::trim).filter(|s| !s.is_empty());
    if let Some(t) = target_str
        && denylist::is_denied_text(t)
    {
        return Err(CollectorError::DeniedTarget {
            target: t.to_string(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        });
    }

    if let Some(p) = pid {
        return resolve_target_pid(p);
    }

    if let Some(raw) = target_str {
        if let Some((parsed_pid, preferred_hwnd)) = parse_native_target_id(raw)? {
            let mut resolved = resolve_target_pid(parsed_pid)?;
            if let Some(hwnd) = preferred_hwnd {
                apply_preferred_hwnd(&mut resolved, hwnd)?;
            }
            return Ok(resolved);
        }
        return resolve_target_str(raw);
    }

    Err(CollectorError::TargetNotFound(
        "no target specified; pass a target name/ID or --pid <pid>".to_string(),
    ))
}

impl McpBackend for AppSnapBackend {
    fn list_targets(&self, cdp_ports: &[u16]) -> Result<Vec<TargetDescriptor>, CollectorError> {
        self.discover_targets(cdp_ports)
    }

    fn capture_snapshot(&self, request: &CaptureRequest) -> Result<Snapshot, CollectorError> {
        let target_str = request
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let cdp_arg = request
            .cdp_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        check_pre_capture_denylist(target_str, cdp_arg, &request.options)?;

        let has_local_files =
            !request.options.log_paths.is_empty() || !request.options.storage_dirs.is_empty();

        // 1. Explicit `--cdp <endpoint>` (optionally paired with `--pid` for hybrid,
        //    a target query string, or local `--log`/`--storage-dir`).
        if let Some(ep) = cdp_arg {
            if let Some(pid) = request.pid {
                let resolved = resolve_target_pid(pid)?;
                let query = target_str.map(strip_cdp_prefix);
                return run_hybrid_capture(
                    ep,
                    query,
                    request.allow_remote_cdp,
                    resolved,
                    &request.options,
                );
            }

            let query = target_str.map(strip_cdp_prefix).filter(|q| !q.is_empty());
            let mut cdp = CdpCollector::new(ep).with_allow_remote(request.allow_remote_cdp);
            if let Some(q) = query {
                cdp = cdp.with_target_query(q);
            }

            let mut snapshot = Snapshot::now(TargetMeta {
                kind: TargetKind::Cdp,
                ..TargetMeta::default()
            });

            if has_local_files {
                let fallback_label = query
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| derive_local_label(&request.options));
                let native = NativeCollector::for_logs_and_storage(fallback_label);
                let collectors: [&dyn Collector; 2] = [&cdp, &native];
                run_collectors(&collectors, &request.options, &mut snapshot)?;
            } else {
                let collectors: [&dyn Collector; 1] = [&cdp];
                run_collectors(&collectors, &request.options, &mut snapshot)?;
            }
            return Ok(snapshot);
        }

        // 2. Explicit `--pid <pid>` (auto-upgrades to `cdp+native` when `--remote-debugging-port` is present).
        if let Some(pid) = request.pid {
            let resolved = resolve_target_pid(pid)?;
            return capture_resolved_native(resolved, request.allow_remote_cdp, &request.options);
        }

        // 3. Positional `target` selector.
        if let Some(raw_target) = target_str {
            // 3a. Direct URL (`http://`, `ws://`, `https://`, `wss://`) -> CDP.
            if is_direct_cdp_url(raw_target) {
                return run_cdp_only_capture(
                    raw_target,
                    None,
                    request.allow_remote_cdp,
                    has_local_files,
                    &request.options,
                );
            }

            // 3b. Explicit `cdp:<rest>` selector.
            if let Some(rest) = strip_prefix_ignore_ascii_case(raw_target, "cdp:") {
                let rest = rest.trim();
                if rest.is_empty() {
                    return Err(CollectorError::TargetNotFound(
                        "empty `cdp:` selector; pass `cdp:<port>`, `cdp:<url>`, or `cdp:<query>`"
                            .to_string(),
                    ));
                }
                if looks_like_cdp_endpoint(rest) {
                    return run_cdp_only_capture(
                        rest,
                        None,
                        request.allow_remote_cdp,
                        has_local_files,
                        &request.options,
                    );
                }
                let matched = self.find_discovered_cdp_target(rest)?;
                let ep = matched.cdp_endpoint.ok_or_else(|| {
                    CollectorError::TargetNotFound(format!(
                        "discovered CDP target `{}` has no debugger endpoint",
                        matched.id
                    ))
                })?;
                return run_cdp_only_capture(
                    &ep,
                    None,
                    request.allow_remote_cdp,
                    has_local_files,
                    &request.options,
                );
            }

            // 3c. Explicit `native:pid-<N>` or `native:pid-<N>-hwnd-0x<hex>` descriptor ID
            //     printed by `appsnap targets`.
            if let Some((pid, preferred_hwnd)) = parse_native_target_id(raw_target)? {
                let mut resolved = resolve_target_pid(pid)?;
                if let Some(hwnd) = preferred_hwnd {
                    apply_preferred_hwnd(&mut resolved, hwnd)?;
                }
                return capture_resolved_native(
                    resolved,
                    request.allow_remote_cdp,
                    &request.options,
                );
            }

            // 3d. Native resolution (PID / window title substring / exe name), with
            //     automatic `cdp+native` hybrid upgrade when `--remote-debugging-port` is present.
            match resolve_target_str(raw_target) {
                Ok(resolved) => {
                    return capture_resolved_native(
                        resolved,
                        request.allow_remote_cdp,
                        &request.options,
                    );
                }
                Err(err @ CollectorError::DeniedTarget { .. }) => return Err(err),
                Err(CollectorError::TargetNotFound(native_msg)) => {
                    // Fallback: check if a locally running CDP target matches the query.
                    if let Ok(matched) = self.find_discovered_cdp_target(raw_target)
                        && let Some(ep) = matched.cdp_endpoint
                    {
                        return run_cdp_only_capture(
                            &ep,
                            None,
                            request.allow_remote_cdp,
                            has_local_files,
                            &request.options,
                        );
                    }
                    return Err(CollectorError::TargetNotFound(native_msg));
                }
                Err(other) => return Err(other),
            }
        }

        // 4. Log/storage-only capture when `--log` or `--storage-dir` is passed without a live target.
        if has_local_files {
            let label = derive_local_label(&request.options);
            let native = NativeCollector::for_logs_and_storage(label.clone());
            let mut snapshot = Snapshot::now(TargetMeta {
                label,
                kind: TargetKind::Native,
                ..TargetMeta::default()
            });
            let collectors: [&dyn Collector; 1] = [&native];
            run_collectors(&collectors, &request.options, &mut snapshot)?;
            return Ok(snapshot);
        }

        Err(CollectorError::TargetNotFound(
            "no target specified; pass a target name/ID, --cdp <endpoint>, --pid <pid>, --log <path>, or --storage-dir <path>".to_string(),
        ))
    }

    fn collect_logs(
        &self,
        request: &LogsRequest,
        store: &SnapshotStore,
    ) -> Result<LogBatch, CollectorError> {
        let target_str = request
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let cdp_arg = request
            .cdp_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let capture_req = request.to_capture_request();
        check_pre_capture_denylist(target_str, cdp_arg, &capture_req.options)?;

        let has_live_target = target_str.is_some() || cdp_arg.is_some() || request.pid.is_some();
        if !has_live_target && request.log_paths.is_empty() {
            return Err(CollectorError::TargetNotFound(
                "no log source specified; pass a target name/ID, --cdp <endpoint>, --pid <pid>, or --log <path>".to_string(),
            ));
        }

        let agent_id = request.effective_agent_id().to_string();
        let mut cursor_key = request.cursor_key();

        if !request.since_last {
            let mut snapshot = self.capture_snapshot(&capture_req)?;
            denylist::check_target_meta(&snapshot.target)?;
            enforce_logs_cap(&mut snapshot.logs);
            return Ok(LogBatch::from_section(
                agent_id,
                cursor_key,
                snapshot.logs,
                request.redact,
                None,
            ));
        }

        let cursor_store = LogCursorStore::from_snapshot_store(store);
        let mut cursor_file = cursor_store
            .load(&agent_id)
            .map_err(|e| CollectorError::Other(format!("failed to load log cursor: {e}")))?;

        let mut combined_entries = Vec::new();
        let mut total_seen = 0usize;
        let mut truncated = false;
        let mut reset_reasons = Vec::new();

        if has_live_target {
            let mut cdp_req = request.clone();
            cdp_req.log_paths.clear();
            if let Some(mut stream) = self.open_cdp_log_stream(&cdp_req)? {
                let cdp_stream_key = stream.stream_key();
                if request.log_paths.is_empty() {
                    cursor_key = cdp_stream_key.clone();
                }
                let wait = Duration::from_millis(request.watch_ms.max(50));
                let cdp_entries = stream.poll(wait)?;
                stream.close();

                let mut sec = LogsSection {
                    entries: cdp_entries,
                    total_count: None,
                    truncated: false,
                };
                enforce_logs_cap(&mut sec);
                if request.redact {
                    redact_logs_section(&mut sec);
                }
                let stream_state = cursor_file
                    .streams
                    .entry(cdp_stream_key.clone())
                    .or_insert_with(|| StreamCursorState::new(cdp_stream_key));
                let delta = stream_state.advance(&sec.entries);
                total_seen = total_seen.saturating_add(delta.len());
                combined_entries.extend(delta);
            } else {
                let mut target_only_req = capture_req;
                target_only_req.options.log_paths.clear();
                let mut snapshot = self.capture_snapshot(&target_only_req)?;
                denylist::check_target_meta(&snapshot.target)?;
                enforce_logs_cap(&mut snapshot.logs);
                if request.redact {
                    redact_logs_section(&mut snapshot.logs);
                }

                let target_stream_key = format!("target:{}", snapshot.target.target_key());
                let stream = cursor_file
                    .streams
                    .entry(target_stream_key.clone())
                    .or_insert_with(|| StreamCursorState::new(target_stream_key));
                let delta = stream.advance(&snapshot.logs.entries);
                total_seen = total_seen.saturating_add(delta.len());
                combined_entries.extend(delta);
            }
        }

        if !request.log_paths.is_empty() {
            let (file_entries, file_total, file_truncated, file_resets) =
                collect_log_files_incremental(
                    &request.log_paths,
                    &mut cursor_file.files,
                    MAX_LOG_ENTRIES,
                )?;
            total_seen = total_seen.saturating_add(file_total);
            truncated |= file_truncated;
            reset_reasons.extend(file_resets);
            combined_entries.extend(file_entries);
        }

        cursor_store
            .save(&mut cursor_file)
            .map_err(|e| CollectorError::Other(format!("failed to save log cursor: {e}")))?;

        let mut logs = LogsSection {
            entries: combined_entries,
            total_count: Some(total_seen),
            truncated,
        };
        enforce_logs_cap(&mut logs);

        let reset_reason = if reset_reasons.is_empty() {
            None
        } else {
            Some(reset_reasons.join("; "))
        };
        Ok(LogBatch::from_section(
            agent_id,
            cursor_key,
            logs,
            request.redact,
            reset_reason,
        ))
    }
}

impl AppSnapBackend {
    /// Resolves a [`CdpLogStream`] when the request targets a CDP or hybrid
    /// (`--remote-debugging-port`) app. Returns `Ok(None)` when no CDP endpoint
    /// is applicable (e.g. file-only or non-CDP native target).
    pub fn open_cdp_log_stream(
        &self,
        request: &LogsRequest,
    ) -> Result<Option<CdpLogStream>, CollectorError> {
        let target_str = request
            .target
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let cdp_arg = request
            .cdp_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        check_pre_capture_denylist(target_str, cdp_arg, &request.to_capture_request().options)?;

        let resolved_config = if let Some(ep) = cdp_arg {
            let mut cfg = CdpCollectorConfig::new(ep);
            cfg.allow_remote = request.allow_remote_cdp;
            cfg.target_query = target_str
                .map(strip_cdp_prefix)
                .filter(|q| !q.is_empty())
                .map(ToOwned::to_owned);
            Some(cfg)
        } else if let Some(pid) = request.pid {
            let resolved = resolve_target_pid(pid)?;
            resolved.cdp_endpoint.map(|ep| {
                let mut cfg = CdpCollectorConfig::new(ep);
                cfg.allow_remote = request.allow_remote_cdp;
                cfg
            })
        } else if let Some(raw_target) = target_str {
            if is_direct_cdp_url(raw_target) {
                let mut cfg = CdpCollectorConfig::new(raw_target);
                cfg.allow_remote = request.allow_remote_cdp;
                Some(cfg)
            } else if let Some(rest) = strip_prefix_ignore_ascii_case(raw_target, "cdp:") {
                let rest = rest.trim();
                if rest.is_empty() {
                    return Err(CollectorError::TargetNotFound(
                        "empty `cdp:` selector; pass `cdp:<port>`, `cdp:<url>`, or `cdp:<query>`"
                            .to_string(),
                    ));
                }
                let ep = if looks_like_cdp_endpoint(rest) {
                    rest.to_string()
                } else {
                    self.find_discovered_cdp_target(rest)?
                        .cdp_endpoint
                        .ok_or_else(|| {
                            CollectorError::TargetNotFound(format!(
                                "discovered CDP target `{rest}` has no debugger endpoint"
                            ))
                        })?
                };
                let mut cfg = CdpCollectorConfig::new(ep);
                cfg.allow_remote = request.allow_remote_cdp;
                Some(cfg)
            } else if let Some((pid, _)) = parse_native_target_id(raw_target)? {
                let resolved = resolve_target_pid(pid)?;
                resolved.cdp_endpoint.map(|ep| {
                    let mut cfg = CdpCollectorConfig::new(ep);
                    cfg.allow_remote = request.allow_remote_cdp;
                    cfg
                })
            } else {
                match resolve_target_str(raw_target) {
                    Ok(resolved) => resolved.cdp_endpoint.map(|ep| {
                        let mut cfg = CdpCollectorConfig::new(ep);
                        cfg.allow_remote = request.allow_remote_cdp;
                        cfg
                    }),
                    Err(err @ CollectorError::DeniedTarget { .. }) => return Err(err),
                    Err(CollectorError::TargetNotFound(native_msg)) => {
                        if let Ok(matched) = self.find_discovered_cdp_target(raw_target)
                            && let Some(ep) = matched.cdp_endpoint
                        {
                            let mut cfg = CdpCollectorConfig::new(ep);
                            cfg.allow_remote = request.allow_remote_cdp;
                            Some(cfg)
                        } else {
                            return Err(CollectorError::TargetNotFound(native_msg));
                        }
                    }
                    Err(other) => return Err(other),
                }
            }
        } else {
            None
        };

        match resolved_config {
            Some(cfg) => CdpLogStream::connect(&cfg, request.timeout_ms).map(Some),
            None => Ok(None),
        }
    }
}

impl AppSnapBackend {
    fn find_discovered_cdp_target(&self, query: &str) -> Result<TargetDescriptor, CollectorError> {
        let q = query.trim().to_ascii_lowercase();
        let mut ports = DEFAULT_CDP_PORTS.to_vec();
        if let Ok(native) = discover_native_targets() {
            for nt in native {
                if let Some(ep) = nt.cdp_endpoint.as_deref()
                    && let Ok(parsed) = CdpEndpoint::parse(ep)
                    && !ports.contains(&parsed.port)
                {
                    ports.push(parsed.port);
                }
            }
        }
        let targets = discover_cdp_targets(&ports, self.probe_timeout_ms);
        targets
            .into_iter()
            .find(|t| {
                let id_tail = t.id.strip_prefix("cdp:").unwrap_or(&t.id);
                t.id.to_ascii_lowercase() == format!("cdp:{q}")
                    || id_tail.to_ascii_lowercase().contains(&q)
                    || t.title.to_ascii_lowercase().contains(&q)
                    || t.detail.to_ascii_lowercase().contains(&q)
            })
            .ok_or_else(|| {
                CollectorError::TargetNotFound(format!(
                    "no running CDP target matching `{query}` on default/detected local CDP ports"
                ))
            })
    }
}

fn parse_native_target_id(raw: &str) -> Result<Option<(u32, Option<isize>)>, CollectorError> {
    let Some(rest) = strip_prefix_ignore_ascii_case(raw.trim(), "native:pid-") else {
        return Ok(None);
    };
    let invalid = || CollectorError::TargetNotFound(format!("invalid native target id `{raw}`"));

    let lower = rest.to_ascii_lowercase();
    if let Some(hwnd_idx) = lower.find("-hwnd-") {
        let pid_str = &rest[..hwnd_idx];
        let hwnd_str = &rest[hwnd_idx + "-hwnd-".len()..];
        let pid: u32 = pid_str.parse().map_err(|_| invalid())?;
        if pid == 0 {
            return Err(invalid());
        }
        let hex = strip_prefix_ignore_ascii_case(hwnd_str, "0x").unwrap_or(hwnd_str);
        if hex.is_empty() {
            return Err(invalid());
        }
        let hwnd_val = usize::from_str_radix(hex, 16).map_err(|_| invalid())?;
        if hwnd_val == 0 {
            return Err(invalid());
        }
        Ok(Some((pid, Some(hwnd_val as isize))))
    } else {
        let pid: u32 = rest.parse().map_err(|_| invalid())?;
        if pid == 0 {
            return Err(invalid());
        }
        Ok(Some((pid, None)))
    }
}

fn apply_preferred_hwnd(
    resolved: &mut ResolvedNativeTarget,
    hwnd: isize,
) -> Result<(), CollectorError> {
    let Ok(windows) = list_top_level_windows() else {
        return Ok(());
    };
    let child_pids = &resolved.process.child_pids;
    if let Some(win) = windows
        .into_iter()
        .find(|w| w.hwnd == hwnd && (w.pid == resolved.pid || child_pids.contains(&w.pid)))
    {
        if denylist::is_denied_text(&win.title) {
            return Err(CollectorError::DeniedTarget {
                target: win.title,
                reason: "protected by ADR-006 proxy denylist".to_string(),
            });
        }
        resolved.hwnd = Some(win.hwnd);
        resolved.title = Some(win.title);
        resolved.window_rect = Some(win.rect);
    }
    Ok(())
}

fn capture_resolved_native(
    resolved: ResolvedNativeTarget,
    allow_remote_cdp: bool,
    options: &CaptureOptions,
) -> Result<Snapshot, CollectorError> {
    if let Some(ep) = resolved.cdp_endpoint.clone() {
        return run_hybrid_capture(&ep, None, allow_remote_cdp, resolved, options);
    }

    let meta = resolved.to_target_meta();
    denylist::check_target_meta(&meta)?;
    let mut snapshot = Snapshot::now(meta);
    let native = NativeCollector::from_resolved(resolved);
    let collectors: [&dyn Collector; 1] = [&native];
    run_collectors(&collectors, options, &mut snapshot)?;
    Ok(snapshot)
}

fn run_hybrid_capture(
    cdp_endpoint: &str,
    target_query: Option<&str>,
    allow_remote_cdp: bool,
    resolved: ResolvedNativeTarget,
    options: &CaptureOptions,
) -> Result<Snapshot, CollectorError> {
    let resolved_meta = resolved.to_target_meta();
    denylist::check_target_meta(&resolved_meta)?;

    // Leave label/title/viewport unset initially so `CdpCollector` supplies the
    // richer web page metadata first, while `NativeCollector` fills pid/exe/mem
    // and acts as fallback if CDP metadata is absent.
    let initial_meta = TargetMeta {
        label: String::new(),
        kind: TargetKind::Hybrid,
        pid: resolved_meta.pid,
        exe: resolved_meta.exe,
        memory_bytes: resolved_meta.memory_bytes,
        extra: resolved_meta.extra,
        ..TargetMeta::default()
    };

    let mut cdp = CdpCollector::new(cdp_endpoint).with_allow_remote(allow_remote_cdp);
    if let Some(q) = target_query.filter(|s| !s.trim().is_empty()) {
        cdp = cdp.with_target_query(q);
    }
    let native = NativeCollector::from_resolved(resolved).skip_uia(true);

    let mut snapshot = Snapshot::now(initial_meta);
    let collectors: [&dyn Collector; 2] = [&cdp, &native];
    run_collectors(&collectors, options, &mut snapshot)?;
    Ok(snapshot)
}

fn run_cdp_only_capture(
    endpoint: &str,
    target_query: Option<&str>,
    allow_remote_cdp: bool,
    include_local_files: bool,
    options: &CaptureOptions,
) -> Result<Snapshot, CollectorError> {
    let mut cdp = CdpCollector::new(endpoint).with_allow_remote(allow_remote_cdp);
    if let Some(q) = target_query.filter(|s| !s.trim().is_empty()) {
        cdp = cdp.with_target_query(q);
    }

    let mut snapshot = Snapshot::now(TargetMeta {
        kind: TargetKind::Cdp,
        ..TargetMeta::default()
    });

    if include_local_files {
        let native = NativeCollector::for_logs_and_storage(derive_local_label(options));
        let collectors: [&dyn Collector; 2] = [&cdp, &native];
        run_collectors(&collectors, options, &mut snapshot)?;
    } else {
        let collectors: [&dyn Collector; 1] = [&cdp];
        run_collectors(&collectors, options, &mut snapshot)?;
    }
    Ok(snapshot)
}

fn check_pre_capture_denylist(
    target: Option<&str>,
    cdp_endpoint: Option<&str>,
    options: &CaptureOptions,
) -> Result<(), CollectorError> {
    if let Some(t) = target
        && denylist::is_denied_text(t)
    {
        return Err(CollectorError::DeniedTarget {
            target: t.to_string(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        });
    }
    if let Some(ep) = cdp_endpoint
        && denylist::is_denied_text(ep)
    {
        return Err(CollectorError::DeniedTarget {
            target: ep.to_string(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        });
    }
    for path in &options.log_paths {
        denylist::check_path(path)?;
    }
    for dir in &options.storage_dirs {
        denylist::check_path(dir)?;
    }
    Ok(())
}

fn is_direct_cdp_url(raw: &str) -> bool {
    strip_prefix_ignore_ascii_case(raw, "http://").is_some()
        || strip_prefix_ignore_ascii_case(raw, "ws://").is_some()
        || strip_prefix_ignore_ascii_case(raw, "https://").is_some()
        || strip_prefix_ignore_ascii_case(raw, "wss://").is_some()
}

fn looks_like_cdp_endpoint(rest: &str) -> bool {
    if is_direct_cdp_url(rest) {
        return true;
    }
    if rest.bytes().all(|b| b.is_ascii_digit()) && !rest.is_empty() {
        return true;
    }
    if rest.contains(':') && CdpEndpoint::parse(rest).is_ok() {
        return true;
    }
    false
}

fn strip_cdp_prefix(raw: &str) -> &str {
    strip_prefix_ignore_ascii_case(raw, "cdp:")
        .map(str::trim)
        .unwrap_or(raw)
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() || !s.is_char_boundary(prefix.len()) {
        return None;
    }
    let head = &s[..prefix.len()];
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn derive_local_label(options: &CaptureOptions) -> String {
    if let Some(first_log) = options.log_paths.first()
        && let Some(name) = first_log.file_name().and_then(|n| n.to_str())
        && !name.trim().is_empty()
    {
        return name.to_string();
    }
    if let Some(first_dir) = options.storage_dirs.first()
        && let Some(name) = first_dir.file_name().and_then(|n| n.to_str())
        && !name.trim().is_empty()
    {
        return name.to_string();
    }
    "local".to_string()
}

fn display_program_label(program: &str) -> String {
    Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(program)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_direct_and_shorthand_cdp_endpoints() {
        assert!(is_direct_cdp_url("http://127.0.0.1:9222"));
        assert!(is_direct_cdp_url("WS://localhost:9222/devtools/page/1"));
        assert!(!is_direct_cdp_url("Notepad"));

        assert!(looks_like_cdp_endpoint("9222"));
        assert!(looks_like_cdp_endpoint("127.0.0.1:9222"));
        assert!(looks_like_cdp_endpoint("[::1]:9222"));
        assert!(looks_like_cdp_endpoint("http://127.0.0.1:9222"));
        assert!(!looks_like_cdp_endpoint("PAGE-1"));
        assert!(!looks_like_cdp_endpoint("Acme Dashboard"));
    }

    #[test]
    fn pre_capture_denylist_refuses_adr006_targets_and_paths() {
        let backend = AppSnapBackend::new();
        let req = CaptureRequest {
            target: Some("sing-box.exe".to_string()),
            ..CaptureRequest::default()
        };
        let err = backend.capture_snapshot(&req).unwrap_err();
        assert!(matches!(err, CollectorError::DeniedTarget { .. }));

        let req_path = CaptureRequest {
            options: CaptureOptions {
                log_paths: vec![std::path::PathBuf::from(r"C:\Tools\sing-box\app.log")],
                ..CaptureOptions::default()
            },
            ..CaptureRequest::default()
        };
        let err = backend.capture_snapshot(&req_path).unwrap_err();
        assert!(matches!(err, CollectorError::DeniedTarget { .. }));
    }

    #[test]
    fn parses_native_target_ids_with_and_without_hwnd() {
        assert_eq!(
            parse_native_target_id("native:pid-1234").unwrap(),
            Some((1234, None))
        );
        assert_eq!(
            parse_native_target_id("native:pid-72000-hwnd-0x2b15ca").unwrap(),
            Some((72000, Some(0x2b15ca)))
        );
        assert_eq!(
            parse_native_target_id("NATIVE:PID-42-HWND-0X1A2B").unwrap(),
            Some((42, Some(0x1a2b)))
        );
        assert_eq!(parse_native_target_id("Notepad").unwrap(), None);

        for invalid in [
            "native:pid-0",
            "native:pid-abc",
            "native:pid-12-hwnd-",
            "native:pid-12-hwnd-0x",
            "native:pid-12-hwnd-0x0",
            "native:pid-12-hwnd-0xZZZZ",
        ] {
            let err = parse_native_target_id(invalid).unwrap_err();
            assert!(
                matches!(err, CollectorError::TargetNotFound(_)),
                "expected TargetNotFound for `{invalid}`, got {err:?}"
            );
        }
    }

    #[test]
    fn capture_managed_child_redacts_presampled_metrics_alerts() {
        use appsnap_core::{MetricsAlert, MetricsAlertKind, ProcessMetricsSample};

        let backend = AppSnapBackend::new();
        let pre = MetricsSection {
            current: Some(ProcessMetricsSample {
                timestamp_ms: 100,
                process_count: 1,
                cpu_pct_tenths: Some(50),
                memory_bytes: 16 * 1024 * 1024,
                handles: Some(40),
                threads: Some(2),
                open_sockets: 0,
            }),
            min: None,
            max: None,
            sample_count: 1,
            window_ms: 0,
            alerts: vec![MetricsAlert {
                kind: MetricsAlertKind::MemoryRising,
                timestamp_ms: 100,
                message: "memory rising token=sk-testsecretkey1234567890abcdef".to_string(),
            }],
        };

        let snap = backend
            .capture_managed_child(ManagedChildCapture {
                program: "worker.exe",
                child_pid: 999_999,
                alive: false,
                exit_code: Some(0),
                cdp_endpoint: None,
                allow_remote_cdp: false,
                child_logs: ChildLogBuffer::default(),
                metrics: Some(pre),
                options: &CaptureOptions::default(),
            })
            .expect("capture managed child with pre-sampled metrics");

        assert_eq!(snap.metrics.alerts.len(), 1);
        assert!(
            !snap.metrics.alerts[0]
                .message
                .contains("sk-testsecretkey1234567890abcdef"),
            "secret leaked in pre-sampled alert: {}",
            snap.metrics.alerts[0].message
        );
        assert!(snap.metrics.alerts[0].message.contains("<REDACTED"));
    }
}
