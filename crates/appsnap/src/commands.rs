//! Subcommand handlers for `appsnap`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use appsnap_cdp::CdpLogStream;
use appsnap_core::{
    CaptureOptions, CollectorError, FileCursorState, GcPolicy, GcReport, HistoryEntry, LogBatch,
    LogCursorStore, LogEntry, LogLevel, LogsSection, MAX_FRAME_BYTES, MAX_LOG_ENTRIES,
    MAX_VALUE_RENDER_CHARS, MetricsAggregator, MetricsFollowConfig, MetricsSection, RenderOptions,
    SectionMask, Snapshot, SnapshotStore, StoreError, StreamCursorState, TargetDescriptor,
    denylist, diff_snapshots, diff_snapshots_compact, diff_text_lines, enforce_logs_cap,
    format_bytes, format_log_line, normalize_cursor_path_key, redact_logs_section, redact_snapshot,
    redact_text, render_diff, render_json, render_logs_text_with_warning, render_text,
    render_text_like, sanitize_agent_id, select_budgeted_log_indices,
};
use appsnap_mcp::{LogsRequest, McpBackend, McpError, serve_stdio};
use appsnap_native::{
    ChildLogBuffer, DEFAULT_METRICS_INTERVAL_MS, FollowMetricsOptions, ManagedChild,
    OsProcessSampler, ProcessTreeSampler, collect_log_files_incremental, collect_metrics_window,
    follow_metrics_for_pid, spawn_managed_child_with_sinks,
};
use serde_json::json;
use thiserror::Error;

use crate::cli::{
    CaptureArgs, Cli, Command, DiffArgs, GcArgs, HistoryArgs, LogsArgs, MetricsArgs, RunArgs,
    SeeArgs, TargetsArgs, parse_cdp_ports, parse_sections_arg,
};
use crate::router::{AppSnapBackend, ManagedChildCapture, resolve_metrics_target};

type TeeSink = Option<Box<dyn io::Write + Send>>;

static OUT_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Top-level CLI execution errors.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("{0}")]
    Usage(String),

    #[error("{0}")]
    Collector(#[from] CollectorError),

    #[error("{0}")]
    Store(#[from] StoreError),

    #[error("{0}")]
    Mcp(#[from] McpError),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("{0}")]
    Other(String),
}

/// Executes a parsed [`Cli`] command, writing normal output to `stdout`.
pub fn execute(cli: Cli) -> Result<(), CliError> {
    let mut stdout = io::stdout().lock();
    execute_with_writer(cli, &mut stdout)
}

/// Executes a parsed [`Cli`] command, writing normal output to `writer`
/// (except `mcp`, which owns process stdio directly).
pub fn execute_with_writer<W: io::Write>(cli: Cli, writer: &mut W) -> Result<(), CliError> {
    let store = open_store(cli.store_dir)?;
    let backend = AppSnapBackend::new();

    match cli.command {
        Command::See(args) => cmd_see(args, &backend, &store, writer),
        Command::Capture(args) => cmd_capture(args, &backend, &store, writer),
        Command::Diff(args) => cmd_diff(args, &store, writer),
        Command::Targets(args) => cmd_targets(args, &backend, writer),
        Command::Run(args) => cmd_run(args, &backend, &store, writer),
        Command::Logs(args) => cmd_logs(args, &backend, &store, writer),
        Command::History(args) => cmd_history(args, &store, writer),
        Command::Gc(args) => cmd_gc(args, &store, writer),
        Command::Metrics(args) => cmd_metrics(args, writer),
        Command::Mcp => {
            serve_stdio(&backend, &store)?;
            Ok(())
        }
    }
}

fn open_store(override_dir: Option<PathBuf>) -> Result<SnapshotStore, CliError> {
    match override_dir {
        Some(dir) if !dir.as_os_str().is_empty() => {
            denylist::check_path(&dir)?;
            Ok(SnapshotStore::new(dir))
        }
        _ => Ok(SnapshotStore::default_home()?),
    }
}

fn cmd_see<W: io::Write>(
    args: SeeArgs,
    backend: &AppSnapBackend,
    store: &SnapshotStore,
    writer: &mut W,
) -> Result<(), CliError> {
    if let Some(ref out_path) = args.out {
        denylist::check_path(out_path)?;
    }

    let request = args.capture.to_capture_request().map_err(CliError::Usage)?;
    let snapshot = backend.capture_snapshot(&request)?;

    let render_opts = RenderOptions {
        sections: request.options.sections,
        budget_chars: request.options.budget_chars,
        ..RenderOptions::default()
    };

    let (output, should_save_for_diff) = if args.diff {
        let target_key = snapshot.target.target_key();
        match store.latest_for_target(&target_key)? {
            Some((_entry, prev)) => {
                let diff = if args.capture.json || request.options.budget_chars.is_none() {
                    diff_snapshots(&prev, &snapshot, request.options.sections)
                } else {
                    diff_snapshots_compact(&prev, &snapshot, request.options.sections)
                };
                let changed = !diff.is_unchanged();
                let rendered = if args.capture.json {
                    serde_json::to_string_pretty(&diff)?
                } else {
                    render_diff(&diff, request.options.budget_chars)
                };
                (rendered, changed)
            }
            None => {
                let rendered = if args.capture.json {
                    render_json(&snapshot, true)?
                } else {
                    let body = render_text(&snapshot, &render_opts);
                    format!(
                        "# diff: no previous snapshot for \"{target_key}\"; saved baseline\n{body}"
                    )
                };
                (rendered, true)
            }
        }
    } else if args.capture.json {
        (render_json(&snapshot, true)?, false)
    } else {
        (render_text(&snapshot, &render_opts), false)
    };

    if args.save || should_save_for_diff {
        let rendered_txt = render_text(&snapshot, &render_opts);
        store.save(&snapshot, &rendered_txt)?;
    }

    if let Some(ref out_path) = args.out {
        write_output_file_atomic(out_path, output.as_bytes())?;
    }

    writeln!(writer, "{output}")?;
    Ok(())
}

fn cmd_capture<W: io::Write>(
    args: CaptureArgs,
    backend: &AppSnapBackend,
    store: &SnapshotStore,
    writer: &mut W,
) -> Result<(), CliError> {
    if let Some(ref out_path) = args.out {
        denylist::check_path(out_path)?;
    }

    let request = args.capture.to_capture_request().map_err(CliError::Usage)?;
    let snapshot = backend.capture_snapshot(&request)?;

    let render_opts = RenderOptions {
        sections: request.options.sections,
        budget_chars: request.options.budget_chars,
        ..RenderOptions::default()
    };
    let rendered_txt = render_text(&snapshot, &render_opts);
    let saved = store.save(&snapshot, &rendered_txt)?;

    if let Some(ref out_path) = args.out {
        let is_json_out = out_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let content = if is_json_out {
            render_json(&snapshot, true)?
        } else {
            rendered_txt.clone()
        };
        write_output_file_atomic(out_path, content.as_bytes())?;
    }

    let summary = build_one_line_summary(&snapshot, &saved.id, saved.size_bytes);
    if args.capture.json {
        let mut payload = json!({
            "id": saved.id,
            "slug": saved.slug,
            "txt_path": saved.txt_path,
            "json_path": saved.json_path,
            "target_label": saved.target_label,
            "target_kind": saved.target_kind,
            "size_bytes": saved.size_bytes,
            "redacted": snapshot.redacted,
            "summary": summary,
        });
        if let Some(ref out_path) = args.out
            && let Some(obj) = payload.as_object_mut()
        {
            obj.insert("out_path".to_string(), json!(out_path));
        }
        writeln!(writer, "{}", serde_json::to_string_pretty(&payload)?)?;
    } else {
        if let Some(ref out_path) = args.out {
            writeln!(writer, "out: {}", out_path.display())?;
        }
        writeln!(writer, "saved: {}", saved.txt_path.display())?;
        writeln!(writer, "json: {}", saved.json_path.display())?;
        writeln!(writer, "summary: {summary}")?;
    }

    Ok(())
}

fn cmd_diff<W: io::Write>(
    args: DiffArgs,
    store: &SnapshotStore,
    writer: &mut W,
) -> Result<(), CliError> {
    let sections = parse_sections_arg(&args.sections).map_err(CliError::Usage)?;
    let budget_chars = if args.full { None } else { args.budget };

    let old_loaded = load_snapshot_ref(store, &args.old)?;
    let new_loaded = load_snapshot_ref(store, &args.new)?;

    match (old_loaded, new_loaded) {
        (LoadedSnapshot::Structured(old_snap), LoadedSnapshot::Structured(new_snap)) => {
            let diff = if args.json || args.full {
                diff_snapshots(&old_snap, &new_snap, sections)
            } else {
                diff_snapshots_compact(&old_snap, &new_snap, sections)
            };
            if args.json {
                writeln!(writer, "{}", serde_json::to_string_pretty(&diff)?)?;
            } else {
                writeln!(writer, "{}", render_diff(&diff, budget_chars))?;
            }
        }
        (old_item, new_item) => {
            // At least one side is text; render the other the way it was.
            let text_of = |item: &LoadedSnapshot| match item {
                LoadedSnapshot::Text(t) => t.clone(),
                LoadedSnapshot::Structured(_) => String::new(),
            };
            let (old_saved, new_saved) = (text_of(&old_item), text_of(&new_item));
            let old_text = match old_item {
                LoadedSnapshot::Structured(s) => render_text_like(&s, sections, &new_saved),
                LoadedSnapshot::Text(t) => t,
            };
            let new_text = match new_item {
                LoadedSnapshot::Structured(s) => render_text_like(&s, sections, &old_saved),
                LoadedSnapshot::Text(t) => t,
            };
            let diff_text = diff_text_lines(&old_text, &new_text);
            let output = apply_text_budget(diff_text, budget_chars);
            if args.json {
                let payload = json!({
                    "unchanged": output == "unchanged",
                    "diff": output,
                });
                writeln!(writer, "{}", serde_json::to_string_pretty(&payload)?)?;
            } else {
                writeln!(writer, "{output}")?;
            }
        }
    }

    Ok(())
}

fn cmd_targets<W: io::Write>(
    args: TargetsArgs,
    backend: &AppSnapBackend,
    writer: &mut W,
) -> Result<(), CliError> {
    let ports = parse_cdp_ports(&args.cdp_ports).map_err(CliError::Usage)?;
    let scoped_backend = backend.clone().with_probe_timeout_ms(args.timeout_ms);
    let targets = scoped_backend.list_targets(&ports)?;

    if args.json {
        writeln!(writer, "{}", serde_json::to_string_pretty(&targets)?)?;
    } else {
        writeln!(writer, "{}", format_targets_text(&targets))?;
    }

    Ok(())
}

fn cmd_run<W: io::Write>(
    args: RunArgs,
    backend: &AppSnapBackend,
    store: &SnapshotStore,
    writer: &mut W,
) -> Result<(), CliError> {
    if args.follow && args.out.is_some() {
        return Err(CliError::Usage(
            "--out cannot be used with --follow (follow mode streams to stdout)".to_string(),
        ));
    }
    if let Some(ref out_path) = args.out {
        denylist::check_path(out_path)?;
    }

    let (program, child_args) = args
        .command
        .split_first()
        .ok_or_else(|| CliError::Usage("missing command after `--`".to_string()))?;

    let sections = parse_sections_arg(&args.sections).map_err(CliError::Usage)?;
    let budget_chars = if args.full { None } else { Some(args.budget) };
    let options = CaptureOptions {
        sections,
        watch_ms: 0, // `appsnap run --watch` controls child wait window directly.
        budget_chars,
        redact: !args.no_redact,
        include_bodies: args.bodies,
        log_paths: args.log_paths.clone(),
        storage_dirs: args.storage_dirs.clone(),
        timeout_ms: args.timeout_ms,
    };

    // Enforce ADR-006 on paths before spawning the child.
    for p in &options.log_paths {
        denylist::check_path(p)?;
    }
    for d in &options.storage_dirs {
        denylist::check_path(d)?;
    }
    if let Some(ref ep) = args.cdp
        && denylist::is_denied_text(ep)
    {
        return Err(CliError::Collector(CollectorError::DeniedTarget {
            target: ep.clone(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        }));
    }

    // When the snapshot is emitted to stdout (no `--out`), tee child stdout to
    // stderr so stdout remains a clean `.appsnap.txt` or JSON document.
    // Never mirror raw unredacted child output during `--follow` (lines are
    // already formatted and redacted on stdout).
    let (stdout_sink, stderr_sink): (TeeSink, TeeSink) = if args.quiet || args.follow {
        (None, None)
    } else if args.out.is_some() {
        (Some(Box::new(io::stdout())), Some(Box::new(io::stderr())))
    } else {
        (Some(Box::new(io::stderr())), Some(Box::new(io::stderr())))
    };

    let buffer = ChildLogBuffer::default();
    let mut child = spawn_managed_child_with_sinks(
        program,
        child_args,
        stdout_sink,
        stderr_sink,
        buffer.clone(),
    )?;
    let child_pid = child.pid();

    if args.follow {
        let mut cdp_stream = if let Some(ref ep) = args.cdp {
            let req = LogsRequest {
                cdp_endpoint: Some(ep.clone()),
                allow_remote_cdp: args.allow_remote_cdp,
                timeout_ms: args.timeout_ms,
                ..LogsRequest::default()
            };
            backend.open_cdp_log_stream(&req)?
        } else {
            None
        };
        let watch_dur = (args.watch_ms > 0).then(|| Duration::from_millis(args.watch_ms));
        follow_child_logs(
            &mut child,
            &buffer,
            &args.log_paths,
            cdp_stream.as_mut(),
            watch_dur,
            Duration::from_millis(100),
            options.redact,
            options.budget_chars,
            args.json,
            writer,
        )?;
        if let Some(stream) = cdp_stream {
            stream.close();
        }
        return Ok(());
    }

    let (alive, exit_code, sampled_metrics) = if args.watch_ms > 0 {
        wait_child_with_metrics(
            &mut child,
            child_pid,
            Duration::from_millis(args.watch_ms),
            options.sections.metrics,
        )?
    } else {
        let status = child.wait()?;
        (false, status.code(), None)
    };

    let capture_result = backend.capture_managed_child(ManagedChildCapture {
        program,
        child_pid,
        alive,
        exit_code,
        cdp_endpoint: args.cdp.as_deref(),
        allow_remote_cdp: args.allow_remote_cdp,
        child_logs: buffer,
        metrics: sampled_metrics,
        options: &options,
    });

    // Ensure a still-running watched child is terminated cleanly so `appsnap run --watch`
    // does not hang or leak background processes.
    if alive {
        let _ = child.kill();
    }

    let snapshot = capture_result?;
    let render_opts = RenderOptions {
        sections: options.sections,
        budget_chars: options.budget_chars,
        ..RenderOptions::default()
    };
    let rendered_txt = render_text(&snapshot, &render_opts);

    let saved = if args.save {
        Some(store.save(&snapshot, &rendered_txt)?)
    } else {
        None
    };

    if let Some(ref out_path) = args.out {
        let is_json_out = out_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let content = if is_json_out {
            render_json(&snapshot, true)?
        } else {
            rendered_txt.clone()
        };
        write_output_file_atomic(out_path, content.as_bytes())?;

        let id = saved.as_ref().map(|s| s.id.as_str()).unwrap_or("unsaved");
        let summary = build_one_line_summary(&snapshot, id, content.len() as u64);
        if args.json {
            let payload = json!({
                "out_path": out_path,
                "saved_id": saved.as_ref().map(|s| &s.id),
                "txt_path": saved.as_ref().map(|s| &s.txt_path),
                "json_path": saved.as_ref().map(|s| &s.json_path),
                "pid": child_pid,
                "exit_code": exit_code,
                "redacted": snapshot.redacted,
                "summary": summary,
            });
            writeln!(writer, "{}", serde_json::to_string_pretty(&payload)?)?;
        } else {
            writeln!(writer, "saved: {}", out_path.display())?;
            if let Some(ref s) = saved {
                writeln!(writer, "store: {}", s.txt_path.display())?;
                writeln!(writer, "json: {}", s.json_path.display())?;
            }
            writeln!(writer, "summary: {summary}")?;
        }
    } else if args.json {
        writeln!(writer, "{}", render_json(&snapshot, true)?)?;
    } else {
        writeln!(writer, "{rendered_txt}")?;
    }

    Ok(())
}

fn cmd_logs<W: io::Write>(
    args: LogsArgs,
    backend: &AppSnapBackend,
    store: &SnapshotStore,
    writer: &mut W,
) -> Result<(), CliError> {
    if let Some(ref agent) = args.agent {
        if agent.trim().is_empty() {
            return Err(CliError::Usage("--agent must not be empty".to_string()));
        }
        sanitize_agent_id(agent)?;
    }

    if !args.command.is_empty() {
        if args.target.is_some() {
            return Err(CliError::Usage(
                "cannot specify both a positional target and `-- <command>`".to_string(),
            ));
        }
        return cmd_logs_command(args, backend, writer);
    }

    let request = args.to_logs_request();
    if args.follow {
        return follow_external_logs(&args, &request, backend, store, writer);
    }

    let batch = backend.collect_logs(&request, store)?;
    if args.json {
        writeln!(writer, "{}", serde_json::to_string_pretty(&batch)?)?;
        return Ok(());
    }

    if request.since_last && batch.logs.entries.is_empty() {
        writeln!(writer, "unchanged")?;
        return Ok(());
    }

    let rendered = render_logs_text_with_warning(
        &batch.logs,
        batch.redacted,
        batch.reset_reason.as_deref(),
        request.budget_chars,
        MAX_VALUE_RENDER_CHARS,
    );
    writeln!(writer, "{rendered}")?;
    Ok(())
}

fn cmd_logs_command<W: io::Write>(
    args: LogsArgs,
    backend: &AppSnapBackend,
    writer: &mut W,
) -> Result<(), CliError> {
    if args.since_last {
        return Err(CliError::Usage(
            "--since-last cannot be combined with `-- <command>` (spawned commands have no persistent cursor)"
                .to_string(),
        ));
    }

    let (program, child_args) = args
        .command
        .split_first()
        .ok_or_else(|| CliError::Usage("missing command after `--`".to_string()))?;

    for p in &args.log_paths {
        denylist::check_path(p)?;
    }
    if let Some(ref ep) = args.cdp
        && denylist::is_denied_text(ep)
    {
        return Err(CliError::Collector(CollectorError::DeniedTarget {
            target: ep.clone(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        }));
    }

    // Never mirror raw unredacted child output to stderr in `appsnap logs -- <cmd>`.
    let buffer = ChildLogBuffer::default();
    let mut child =
        spawn_managed_child_with_sinks(program, child_args, None, None, buffer.clone())?;
    let request = args.to_logs_request();
    let mut cdp_stream = if args.cdp.is_some() {
        backend.open_cdp_log_stream(&request)?
    } else {
        None
    };

    if args.follow {
        let watch_dur = (args.watch_ms > 0).then(|| Duration::from_millis(args.watch_ms));
        follow_child_logs(
            &mut child,
            &buffer,
            &args.log_paths,
            cdp_stream.as_mut(),
            watch_dur,
            Duration::from_millis(args.poll_ms),
            request.redact,
            request.budget_chars,
            args.json,
            writer,
        )?;
        if let Some(stream) = cdp_stream {
            stream.close();
        }
        return Ok(());
    }

    if args.watch_ms > 0 {
        if child
            .wait_timeout(Duration::from_millis(args.watch_ms))?
            .is_none()
        {
            let _ = child.kill();
        }
    } else {
        let _ = child.wait()?;
    }

    let mut entries = buffer.snapshot_entries().0;
    let mut total = buffer.total_count();
    let mut truncated = entries.len() < total;
    if !args.log_paths.is_empty() {
        let mut cursors = BTreeMap::new();
        let (file_entries, file_total, file_trunc, _) =
            collect_log_files_incremental(&args.log_paths, &mut cursors, MAX_LOG_ENTRIES)?;
        entries.extend(file_entries);
        total = total.saturating_add(file_total);
        truncated |= file_trunc;
    }
    if let Some(ref mut stream) = cdp_stream {
        entries.extend(stream.poll(Duration::from_millis(50))?);
    }
    if let Some(stream) = cdp_stream {
        stream.close();
    }

    let logs = LogsSection {
        entries,
        total_count: Some(total),
        truncated,
    };
    let batch = LogBatch::from_section(
        request.effective_agent_id(),
        format!("cmd:{program}"),
        logs,
        request.redact,
        None,
    );

    if args.json {
        writeln!(writer, "{}", serde_json::to_string_pretty(&batch)?)?;
    } else {
        writeln!(
            writer,
            "{}",
            render_logs_text_with_warning(
                &batch.logs,
                batch.redacted,
                batch.reset_reason.as_deref(),
                request.budget_chars,
                MAX_VALUE_RENDER_CHARS,
            )
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn follow_child_logs<W: io::Write>(
    child: &mut appsnap_native::ManagedChild,
    buffer: &ChildLogBuffer,
    log_paths: &[PathBuf],
    mut cdp_stream: Option<&mut CdpLogStream>,
    watch_duration: Option<Duration>,
    poll_interval: Duration,
    redact: bool,
    budget_chars: Option<usize>,
    json: bool,
    writer: &mut W,
) -> Result<(), CliError> {
    if !json && !redact {
        writeln!(writer, "# [WARNING: redaction disabled]")?;
        writer.flush()?;
    }

    let deadline = watch_duration.map(|d| Instant::now() + d);
    let mut child_cursor = 0usize;
    let mut file_cursors: BTreeMap<String, FileCursorState> = BTreeMap::new();

    loop {
        let loop_start = Instant::now();
        let exited = child.try_wait()?.is_some();
        if exited {
            child.join_io();
        }

        let read = buffer.read_since(child_cursor);
        child_cursor = read.next_cursor;
        let mut entries = read.entries;
        let mut resets = Vec::new();
        if read.dropped > 0 {
            resets.push(format!(
                "child log buffer dropped {} older lines",
                read.dropped
            ));
        }

        if !log_paths.is_empty() {
            let (file_entries, _, _, file_resets) =
                collect_log_files_incremental(log_paths, &mut file_cursors, MAX_LOG_ENTRIES)?;
            entries.extend(file_entries);
            resets.extend(file_resets);
        }

        if let Some(stream) = cdp_stream.as_deref_mut() {
            let wait = if entries.is_empty() && !exited {
                remaining_poll_wait(deadline, poll_interval)
            } else {
                Duration::ZERO
            };
            entries.extend(stream.poll(wait)?);
            if stream.is_closed() {
                cdp_stream = None;
            }
        }

        if !entries.is_empty() || !resets.is_empty() {
            emit_follow_batch(writer, &entries, &resets, redact, budget_chars, json)?;
        }

        if exited {
            break;
        }
        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            let _ = child.kill();
            let tail = buffer.read_since(child_cursor);
            if !tail.entries.is_empty() {
                emit_follow_batch(writer, &tail.entries, &[], redact, budget_chars, json)?;
            }
            break;
        }
        sleep_remaining_poll_interval(loop_start, deadline, poll_interval);
    }

    Ok(())
}

fn follow_external_logs<W: io::Write>(
    args: &LogsArgs,
    request: &LogsRequest,
    backend: &AppSnapBackend,
    store: &SnapshotStore,
    writer: &mut W,
) -> Result<(), CliError> {
    let mut cdp_stream = backend.open_cdp_log_stream(request)?;
    if cdp_stream.is_none() && request.log_paths.is_empty() {
        return Err(CliError::Collector(CollectorError::TargetNotFound(
            "no streamable log source found; pass --cdp <endpoint>, --log <path>, or -- <cmd>"
                .to_string(),
        )));
    }

    if !args.json && !request.redact {
        writeln!(writer, "# [WARNING: redaction disabled]")?;
        writer.flush()?;
    }

    let agent_id = request.effective_agent_id().to_string();
    let cursor_store = LogCursorStore::from_snapshot_store(store);
    let mut cursor_file = if request.since_last {
        cursor_store.load(&agent_id)?
    } else {
        appsnap_core::AgentCursorFile::new(&agent_id, "")
    };

    let cdp_stream_key = cdp_stream.as_ref().map(CdpLogStream::stream_key);
    let mut cdp_initial_replay_pending = cdp_stream.is_some();
    let mut seen_files: BTreeMap<String, bool> = BTreeMap::new();

    let poll_interval = Duration::from_millis(args.poll_ms);
    let deadline =
        (args.watch_ms > 0).then(|| Instant::now() + Duration::from_millis(args.watch_ms));

    loop {
        let loop_start = Instant::now();
        let mut entries = Vec::new();
        let mut resets = Vec::new();
        let mut cursor_dirty = false;

        if let Some(ref mut stream) = cdp_stream {
            let wait = if cdp_initial_replay_pending {
                remaining_poll_wait(deadline, poll_interval.max(Duration::from_millis(50)))
            } else {
                remaining_poll_wait(deadline, poll_interval)
            };
            let mut cdp_entries = stream.poll(wait)?;
            if stream.is_closed()
                && let Some(closed_stream) = cdp_stream.take()
            {
                closed_stream.close();
            }
            if request.redact {
                let mut sec = LogsSection {
                    entries: cdp_entries,
                    total_count: None,
                    truncated: false,
                };
                redact_logs_section(&mut sec);
                cdp_entries = sec.entries;
            }

            if request.since_last {
                if let Some(ref key) = cdp_stream_key {
                    let st = cursor_file
                        .streams
                        .entry(key.clone())
                        .or_insert_with(|| StreamCursorState::new(key.clone()));
                    if cdp_initial_replay_pending {
                        cdp_entries = st.advance(&cdp_entries);
                    } else if !cdp_entries.is_empty() {
                        st.record(&cdp_entries);
                    }
                    if !cdp_entries.is_empty() {
                        cursor_dirty = true;
                    }
                }
            }
            cdp_initial_replay_pending = false;
            entries.extend(cdp_entries);
        }

        if !request.log_paths.is_empty() {
            for path in &request.log_paths {
                let key = normalize_cursor_path_key(path);
                let prev = cursor_file.files.get(&key);
                match appsnap_native::read_log_file_incremental(
                    path,
                    prev,
                    MAX_LOG_ENTRIES,
                    appsnap_native::DEFAULT_LOG_TAIL_BYTES,
                ) {
                    Ok(read) => {
                        seen_files.insert(key.clone(), true);
                        if let Some(reason) = read.reset_reason {
                            resets.push(reason);
                            cursor_dirty = true;
                        }
                        if !read.entries.is_empty()
                            || cursor_file.files.get(&key) != Some(&read.next_cursor)
                        {
                            cursor_file.files.insert(key, read.next_cursor);
                            cursor_dirty = true;
                        }
                        entries.extend(read.entries);
                    }
                    Err(CollectorError::Io(ref io_err))
                        if io_err.kind() == io::ErrorKind::NotFound
                            && seen_files.get(&key).copied().unwrap_or(false) =>
                    {
                        // Transient gap while log file is being rotated; wait for next poll.
                    }
                    Err(err) => return Err(CliError::Collector(err)),
                }
            }
        }

        if !entries.is_empty() || !resets.is_empty() {
            emit_follow_batch(
                writer,
                &entries,
                &resets,
                request.redact,
                request.budget_chars,
                args.json,
            )?;
        }

        if request.since_last && cursor_dirty {
            cursor_store.save(&mut cursor_file)?;
        }

        if let Some(dl) = deadline
            && Instant::now() >= dl
        {
            break;
        }
        if request.log_paths.is_empty() && cdp_stream.is_none() {
            break;
        }
        sleep_remaining_poll_interval(loop_start, deadline, poll_interval);
    }

    if let Some(stream) = cdp_stream {
        stream.close();
    }
    Ok(())
}

fn sleep_remaining_poll_interval(
    loop_start: Instant,
    deadline: Option<Instant>,
    poll_interval: Duration,
) {
    let elapsed = loop_start.elapsed();
    if elapsed < poll_interval {
        let sleep_dur = remaining_poll_wait(deadline, poll_interval - elapsed);
        if !sleep_dur.is_zero() {
            std::thread::sleep(sleep_dur);
        }
    }
}

fn remaining_poll_wait(deadline: Option<Instant>, poll_interval: Duration) -> Duration {
    match deadline {
        Some(dl) => dl
            .saturating_duration_since(Instant::now())
            .min(poll_interval),
        None => poll_interval,
    }
}

fn emit_follow_batch<W: io::Write>(
    writer: &mut W,
    entries: &[LogEntry],
    reset_reasons: &[String],
    redact: bool,
    budget_chars: Option<usize>,
    json: bool,
) -> Result<(), CliError> {
    let mut section = LogsSection {
        entries: entries.to_vec(),
        total_count: Some(entries.len()),
        truncated: false,
    };
    enforce_logs_cap(&mut section);
    if redact {
        redact_logs_section(&mut section);
    }

    if json {
        for entry in &section.entries {
            writeln!(writer, "{}", serde_json::to_string(entry)?)?;
        }
        writer.flush()?;
        return Ok(());
    }

    let mut remaining_budget = budget_chars;
    for reason in reset_reasons {
        let line = format!("warn: {reason}");
        if let Some(budget) = remaining_budget {
            let line_chars = line.chars().count() + 1;
            if line_chars >= budget {
                let clamped: String = line.chars().take(budget).collect();
                writeln!(writer, "{clamped}")?;
                remaining_budget = Some(0);
                break;
            }
            remaining_budget = Some(budget - line_chars);
        }
        writeln!(writer, "{line}")?;
    }
    if !section.entries.is_empty() && remaining_budget != Some(0) {
        let (selected, omitted) =
            select_budgeted_log_indices(&section, remaining_budget, MAX_VALUE_RENDER_CHARS);
        for idx in selected {
            writeln!(
                writer,
                "{}",
                format_log_line(&section.entries[idx], MAX_VALUE_RENDER_CHARS)
            )?;
        }
        if omitted > 0 {
            writeln!(writer, "... (+{omitted} omitted; use --full)")?;
        }
    }
    writer.flush()?;
    Ok(())
}

fn cmd_history<W: io::Write>(
    args: HistoryArgs,
    store: &SnapshotStore,
    writer: &mut W,
) -> Result<(), CliError> {
    let entries = if args.limit == 0 {
        Vec::new()
    } else {
        store.list_history(Some(args.limit))?
    };

    if args.json {
        writeln!(writer, "{}", serde_json::to_string_pretty(&entries)?)?;
    } else {
        writeln!(writer, "{}", format_history_text(&entries))?;
    }

    Ok(())
}

fn cmd_gc<W: io::Write>(
    args: GcArgs,
    store: &SnapshotStore,
    writer: &mut W,
) -> Result<(), CliError> {
    let policy = GcPolicy {
        max_age_days: args.days,
        max_bytes: args.max_mb.saturating_mul(1024 * 1024),
    };
    let report = store.gc(policy)?;

    if args.json {
        writeln!(writer, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        writeln!(writer, "{}", format_gc_report(&report))?;
    }

    Ok(())
}

fn cmd_metrics<W: io::Write>(args: MetricsArgs, writer: &mut W) -> Result<(), CliError> {
    let resolved = resolve_metrics_target(args.target.as_deref(), args.pid)?;
    let meta = resolved.to_target_meta();
    denylist::check_target_meta(&meta)?;

    let config = metrics_config_from_args(&args);

    if args.follow {
        let follow_opts = FollowMetricsOptions {
            label: redact_text(&meta.label),
            pid: resolved.pid,
            interval: Duration::from_millis(args.interval_ms),
            duration: (args.duration_ms > 0).then(|| Duration::from_millis(args.duration_ms)),
            json: args.json,
            config,
        };
        follow_metrics_for_pid(&follow_opts, writer)?;
        return Ok(());
    }

    let mut sampler = OsProcessSampler::new(resolved.pid);
    let section = collect_metrics_window(&mut sampler, args.watch_ms, args.interval_ms, &config)?;
    let mut snapshot = Snapshot::now(meta);
    if let Some(cur) = &section.current {
        snapshot.target.memory_bytes = Some(cur.memory_bytes);
    }
    snapshot.metrics = section;
    redact_snapshot(&mut snapshot);

    if args.json {
        writeln!(writer, "{}", render_json(&snapshot, true)?)?;
    } else {
        let render_opts = RenderOptions {
            sections: SectionMask {
                metrics: true,
                ..SectionMask::none()
            },
            budget_chars: None,
            ..RenderOptions::default()
        };
        writeln!(writer, "{}", render_text(&snapshot, &render_opts))?;
    }
    Ok(())
}

fn metrics_config_from_args(args: &MetricsArgs) -> MetricsFollowConfig {
    let cpu_pin_tenths = args.cpu_pin_pct.saturating_mul(10);
    let cpu_recover_tenths = cpu_pin_tenths.saturating_mul(2) / 3;
    MetricsFollowConfig {
        window_ms: args.window_ms,
        memory_rise_pct: args.mem_rise_pct,
        cpu_pin_tenths,
        cpu_recover_tenths,
        ..MetricsFollowConfig::default()
    }
}

fn wait_child_with_metrics(
    child: &mut ManagedChild,
    child_pid: u32,
    timeout: Duration,
    collect_metrics: bool,
) -> Result<(bool, Option<i32>, Option<MetricsSection>), CliError> {
    if !collect_metrics {
        return match child.wait_timeout(timeout)? {
            Some(status) => Ok((false, status.code(), None)),
            None => Ok((true, None, None)),
        };
    }

    let start = Instant::now();
    let deadline = start + timeout;
    let sample_interval = Duration::from_millis(DEFAULT_METRICS_INTERVAL_MS.min(200));
    let mut sampler = OsProcessSampler::new(child_pid);
    let mut agg = MetricsAggregator::default();
    let mut next_sample_at = start;
    let mut any_sample = false;

    loop {
        if let Some(status) = child.try_wait()? {
            child.join_io();
            let metrics = any_sample.then(|| agg.finish());
            return Ok((false, status.code(), metrics));
        }

        let now = Instant::now();
        if now >= next_sample_at {
            let elapsed_ms = start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            match sampler.sample(elapsed_ms) {
                Ok(sample) => {
                    agg.push(sample);
                    any_sample = true;
                }
                Err(err @ CollectorError::DeniedTarget { .. }) => return Err(err.into()),
                Err(_) => {}
            }
            next_sample_at = now + sample_interval;
        }

        if now >= deadline {
            let metrics = any_sample.then(|| agg.finish());
            return Ok((true, None, metrics));
        }

        let remaining = deadline.saturating_duration_since(now);
        let until_sample = next_sample_at.saturating_duration_since(now);
        std::thread::sleep(remaining.min(until_sample).min(Duration::from_millis(25)));
    }
}

fn format_targets_text(targets: &[TargetDescriptor]) -> String {
    if targets.is_empty() {
        return "(no targets found; try `appsnap see --pid <PID>`, `--cdp <ENDPOINT>`, `--log <PATH>`, or `--storage-dir <DIR>`)".to_string();
    }
    let mut out = String::new();
    for (idx, t) in targets.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let _ = write!(out, "{} [{}] \"{}\"", t.id, t.kind, t.title);
        if !t.detail.is_empty() {
            let _ = write!(out, " — {}", t.detail);
        }
        if let Some(pid) = t.pid {
            let pid_paren = format!("(pid {pid})");
            let pid_eq = format!("pid={pid}");
            if !t.detail.contains(&pid_paren) && !t.detail.contains(&pid_eq) {
                let _ = write!(out, " (pid={pid})");
            }
        }
        if let Some(ep) = t.cdp_endpoint.as_deref() {
            let _ = write!(out, " (cdp={ep})");
        }
    }
    out
}

fn format_history_text(entries: &[HistoryEntry]) -> String {
    if entries.is_empty() {
        return "(no saved snapshots)".to_string();
    }
    let mut out = String::new();
    for (idx, e) in entries.iter().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        let kind = e
            .target_kind
            .map(|k| k.to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let label = e.target_label.as_deref().unwrap_or(&e.slug);
        let _ = write!(
            out,
            "{} | {} | {} | \"{}\" | {}B",
            e.id,
            e.captured_at.format("%Y-%m-%dT%H:%M:%SZ"),
            kind,
            label,
            e.size_bytes
        );
    }
    out
}

fn format_gc_report(report: &GcReport) -> String {
    format!(
        "removed {} snapshots ({} files, freed {}B); remaining {} snapshots ({}B)",
        report.removed_snapshots,
        report.removed_files,
        report.freed_bytes,
        report.remaining_snapshots,
        report.remaining_bytes
    )
}

fn build_one_line_summary(snapshot: &Snapshot, id: &str, size_bytes: u64) -> String {
    let ui_count = snapshot.ui.nodes.len();
    let log_count = snapshot.logs.entries.len();
    let err_count = snapshot
        .logs
        .entries
        .iter()
        .filter(|e| e.level == LogLevel::Error)
        .count();
    let req_count = snapshot.network.requests.len();
    let fail_count = snapshot
        .network
        .requests
        .iter()
        .filter(|r| r.is_failed_or_error())
        .count();
    let sock_count = snapshot.network.sockets.len();
    let storage_count = snapshot.storage.items.len();

    let mut line = format!(
        "\"{}\" ({}) | ui={ui_count} logs={log_count} ({err_count} err) net={req_count} ({fail_count} fail, {sock_count} sock) storage={storage_count}",
        snapshot.target.label, snapshot.target.kind
    );
    if let Some(cur) = &snapshot.metrics.current {
        let _ = write!(
            line,
            " metrics=(mem={}, sock={})",
            format_bytes(cur.memory_bytes),
            cur.open_sockets
        );
    }
    let _ = write!(line, " | id={id} ({size_bytes}B)");
    if !snapshot.redacted {
        line.push_str(" | [WARNING: redaction disabled]");
    }
    line
}

#[derive(Debug)]
enum LoadedSnapshot {
    Structured(Box<Snapshot>),
    Text(String),
}

fn load_snapshot_ref(store: &SnapshotStore, reference: &str) -> Result<LoadedSnapshot, CliError> {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return Err(CliError::Usage(
            "snapshot reference must not be empty".to_string(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(CliError::Usage(
            "snapshot reference must not contain NUL bytes".to_string(),
        ));
    }

    let path = resolve_snapshot_path(store, trimmed)?;
    denylist::check_path(&path)?;

    let meta = fs::symlink_metadata(&path).map_err(|e| {
        CliError::Other(format!("failed to read snapshot `{}`: {e}", path.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CliError::Other(format!(
            "snapshot `{}` is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_FRAME_BYTES as u64 {
        return Err(CliError::Other(format!(
            "snapshot `{}` exceeds maximum readable size of {} bytes",
            path.display(),
            MAX_FRAME_BYTES
        )));
    }

    let file = File::open(&path).map_err(|e| {
        CliError::Other(format!("failed to read snapshot `{}`: {e}", path.display()))
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_FRAME_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| {
            CliError::Other(format!("failed to read snapshot `{}`: {e}", path.display()))
        })?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(CliError::Other(format!(
            "snapshot `{}` exceeds maximum readable size of {} bytes",
            path.display(),
            MAX_FRAME_BYTES
        )));
    }

    let is_json_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));

    if is_json_ext {
        let snap: Snapshot = serde_json::from_slice(&bytes).map_err(|e| {
            CliError::Other(format!(
                "invalid snapshot JSON in `{}`: {e}",
                path.display()
            ))
        })?;
        denylist::check_target_meta(&snap.target)?;
        return Ok(LoadedSnapshot::Structured(Box::new(snap)));
    }

    if let Ok(snap) = serde_json::from_slice::<Snapshot>(&bytes) {
        denylist::check_target_meta(&snap.target)?;
        return Ok(LoadedSnapshot::Structured(Box::new(snap)));
    }

    let text = String::from_utf8(bytes).map_err(|e| {
        CliError::Other(format!(
            "snapshot `{}` is not valid UTF-8: {e}",
            path.display()
        ))
    })?;
    let stripped = text.trim_start_matches('\u{feff}');
    if !stripped.starts_with("# appsnap ") {
        return Err(CliError::Other(format!(
            "`{}` is not a valid appsnap snapshot (expected Snapshot JSON or `# appsnap ` text header)",
            path.display()
        )));
    }
    if let Some(header) = stripped.lines().next()
        && denylist::is_denied_text(header)
    {
        return Err(CliError::Collector(CollectorError::DeniedTarget {
            target: header.to_string(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        }));
    }
    Ok(LoadedSnapshot::Text(text))
}

fn is_safe_snapshot_id(id: &str) -> bool {
    !id.is_empty()
        && !id.contains("..")
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains('\0')
        && !id.contains(':')
}

fn resolve_snapshot_path(store: &SnapshotStore, reference: &str) -> Result<PathBuf, CliError> {
    if !reference.contains('\0') {
        let direct = PathBuf::from(reference);
        if fs::symlink_metadata(&direct).is_ok() {
            return Ok(direct);
        }
    }

    // Reject path traversal, NULs, drive prefixes, and NTFS ADS when interpreting
    // as a bare snapshot ID inside the store.
    if !is_safe_snapshot_id(reference) {
        return Err(CliError::Other(format!(
            "snapshot file `{reference}` does not exist"
        )));
    }

    let dir = store.snapshots_dir();
    for ext in ["json", "txt", "appsnap.txt"] {
        let candidate = dir.join(format!("{reference}.{ext}"));
        if candidate.exists() {
            return Ok(candidate);
        }
    }

    let exact = dir.join(reference);
    if exact.exists() {
        return Ok(exact);
    }

    Err(CliError::Other(format!(
        "snapshot `{reference}` not found (checked path and {})",
        dir.display()
    )))
}

fn apply_text_budget(text: String, budget_chars: Option<usize>) -> String {
    let Some(limit) = budget_chars else {
        return text;
    };
    if text.chars().count() <= limit {
        return text;
    }
    if limit <= 1 {
        return text.chars().take(limit).collect();
    }
    let mut clipped: String = text.chars().take(limit - 1).collect();
    clipped.push('…');
    clipped
}

fn write_output_file_atomic(dest: &Path, bytes: &[u8]) -> Result<(), CliError> {
    denylist::check_path(dest)?;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CliError::Usage(format!("invalid output path `{}`", dest.display())))?;
    let seq = OUT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".tmp-appsnap-{}-{seq}-{file_name}",
        std::process::id()
    ));

    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CliError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        if dest.exists() {
            let _ = fs::remove_file(dest);
            if let Err(retry_err) = fs::rename(&tmp_path, dest) {
                let _ = fs::remove_file(&tmp_path);
                return Err(CliError::Io(retry_err));
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(CliError::Io(err));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use appsnap_core::TargetKind;
    use tempfile::TempDir;

    #[test]
    fn format_targets_text_handles_empty_hint_and_dedups_pid() {
        let empty = format_targets_text(&[]);
        assert!(empty.contains("no targets found"));
        assert!(empty.contains("--pid"));
        assert!(empty.contains("--cdp"));
        assert!(empty.contains("--log"));
        assert!(empty.contains("--storage-dir"));

        let targets = vec![
            TargetDescriptor {
                id: "native:pid-72000-hwnd-0x2b15ca".into(),
                kind: TargetKind::Native,
                title: "Legacy Detail".into(),
                detail: "powershell.exe (pid 72000)".into(),
                pid: Some(72000),
                cdp_endpoint: None,
            },
            TargetDescriptor {
                id: "native:pid-888-hwnd-0x10".into(),
                kind: TargetKind::Native,
                title: "Clean Detail".into(),
                detail: "notepad.exe".into(),
                pid: Some(888),
                cdp_endpoint: None,
            },
        ];
        let formatted = format_targets_text(&targets);
        assert!(formatted.contains("powershell.exe (pid 72000)"));
        assert!(!formatted.contains("(pid=72000)"));
        assert!(formatted.contains("notepad.exe (pid=888)"));
    }

    #[test]
    fn snapshot_ref_validation_blocks_unsafe_ids_non_appsnap_text_and_oversized_files() {
        let dir = TempDir::new().unwrap();
        let store = SnapshotStore::new(dir.path().to_path_buf());

        assert!(!is_safe_snapshot_id(""));
        assert!(!is_safe_snapshot_id("snap:ads"));
        assert!(!is_safe_snapshot_id("snap\0bad"));
        assert!(!is_safe_snapshot_id("../escape"));

        let err_colon = load_snapshot_ref(&store, "snap:ads").unwrap_err();
        assert!(err_colon.to_string().contains("does not exist"));

        let err_nul = load_snapshot_ref(&store, "snap\0bad").unwrap_err();
        assert!(err_nul.to_string().contains("NUL"));

        let secret = dir.path().join("plain.txt");
        fs::write(&secret, "not an appsnap snapshot\nSECRET\n").unwrap();
        let err_plain = load_snapshot_ref(&store, secret.to_str().unwrap()).unwrap_err();
        assert!(
            err_plain
                .to_string()
                .contains("not a valid appsnap snapshot")
        );

        let denied_hdr = dir.path().join("denied.appsnap.txt");
        fs::write(
            &denied_hdr,
            "# appsnap v1 | 2026-11-28T03:00:00Z | target: \"sing-box.exe\" | kind: native\n",
        )
        .unwrap();
        let err_denied = load_snapshot_ref(&store, denied_hdr.to_str().unwrap()).unwrap_err();
        assert!(err_denied.to_string().contains("ADR-006"));

        let oversized = dir.path().join("huge.appsnap.txt");
        let f = File::create(&oversized).unwrap();
        f.set_len((MAX_FRAME_BYTES as u64) + 1).unwrap();
        let err_size = load_snapshot_ref(&store, oversized.to_str().unwrap()).unwrap_err();
        assert!(
            err_size
                .to_string()
                .contains("exceeds maximum readable size")
        );

        let valid = dir.path().join("valid.appsnap.txt");
        fs::write(
            &valid,
            "# appsnap v1 | 2026-11-28T03:00:00Z | target: \"App\" | kind: native\n",
        )
        .unwrap();
        #[cfg(windows)]
        {
            let link = dir.path().join("link.appsnap.txt");
            if std::os::windows::fs::symlink_file(&valid, &link).is_ok() {
                let err_link = load_snapshot_ref(&store, link.to_str().unwrap()).unwrap_err();
                assert!(err_link.to_string().contains("not a regular file"));
            }
        }
    }

    #[test]
    fn write_output_file_atomic_creates_and_replaces_cleanly() {
        let dir = TempDir::new().unwrap();
        let out = dir.path().join("nested").join("out.appsnap.txt");
        write_output_file_atomic(&out, b"first").unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"first");
        write_output_file_atomic(&out, b"second").unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"second");
    }

    #[test]
    fn metrics_config_scales_cpu_recovery_hysteresis_with_custom_threshold() {
        use appsnap_core::{MetricsAlertKind, MetricsFollowTracker, ProcessMetricsSample};

        let default_args = MetricsArgs {
            target: None,
            pid: Some(1234),
            follow: true,
            watch_ms: 0,
            interval_ms: 500,
            duration_ms: 0,
            window_ms: 10_000,
            mem_rise_pct: 30,
            cpu_pin_pct: 90,
            json: false,
        };
        let default_cfg = metrics_config_from_args(&default_args);
        assert_eq!(default_cfg.cpu_pin_tenths, 900);
        assert_eq!(default_cfg.cpu_recover_tenths, 600);

        let custom_args = MetricsArgs {
            cpu_pin_pct: 50,
            ..default_args
        };
        let custom_cfg = metrics_config_from_args(&custom_args);
        assert_eq!(custom_cfg.cpu_pin_tenths, 500);
        assert_eq!(custom_cfg.cpu_recover_tenths, 333);
        assert!(custom_cfg.cpu_recover_tenths < custom_cfg.cpu_pin_tenths);

        // Verify no pin/recover flapping around custom threshold (55% -> 45% -> 55% -> 20%).
        let mut tracker = MetricsFollowTracker::new(custom_cfg);
        let mut kinds = Vec::new();
        for (i, &cpu) in [520, 540, 560, 450, 450, 550, 200, 200].iter().enumerate() {
            let alerts = tracker.push(ProcessMetricsSample {
                timestamp_ms: (i as u64) * 500,
                process_count: 1,
                cpu_pct_tenths: Some(cpu),
                memory_bytes: 10 * 1024 * 1024,
                handles: Some(50),
                threads: Some(4),
                open_sockets: 0,
            });
            kinds.extend(alerts.into_iter().map(|a| a.kind));
        }
        assert_eq!(
            kinds,
            vec![MetricsAlertKind::CpuPinned, MetricsAlertKind::CpuRecovered]
        );
    }
}
