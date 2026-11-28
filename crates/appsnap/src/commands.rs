//! Subcommand handlers for `appsnap`.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use appsnap_core::{
    CaptureOptions, CollectorError, GcPolicy, GcReport, HistoryEntry, LogLevel, MAX_FRAME_BYTES,
    RenderOptions, Snapshot, SnapshotStore, StoreError, TargetDescriptor, denylist, diff_snapshots,
    diff_text_lines, render_diff, render_json, render_text,
};
use appsnap_mcp::{McpBackend, McpError, serve_stdio};
use appsnap_native::{ChildLogBuffer, spawn_managed_child_with_sinks};
use serde_json::json;
use thiserror::Error;

use crate::cli::{
    CaptureArgs, Cli, Command, DiffArgs, GcArgs, HistoryArgs, RunArgs, SeeArgs, TargetsArgs,
    parse_cdp_ports, parse_sections_arg,
};
use crate::router::{AppSnapBackend, ManagedChildCapture};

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
        Command::History(args) => cmd_history(args, &store, writer),
        Command::Gc(args) => cmd_gc(args, &store, writer),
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
                let diff = diff_snapshots(&prev, &snapshot, request.options.sections);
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
            let diff = diff_snapshots(&old_snap, &new_snap, sections);
            if args.json {
                writeln!(writer, "{}", serde_json::to_string_pretty(&diff)?)?;
            } else {
                writeln!(writer, "{}", render_diff(&diff, budget_chars))?;
            }
        }
        (old_item, new_item) => {
            let render_opts = RenderOptions {
                sections,
                budget_chars: None,
                ..RenderOptions::default()
            };
            let old_text = match old_item {
                LoadedSnapshot::Structured(s) => render_text(&s, &render_opts),
                LoadedSnapshot::Text(t) => t,
            };
            let new_text = match new_item {
                LoadedSnapshot::Structured(s) => render_text(&s, &render_opts),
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
    let (stdout_sink, stderr_sink): (TeeSink, TeeSink) = if args.quiet {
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

    let (alive, exit_code) = if args.watch_ms > 0 {
        match child.wait_timeout(Duration::from_millis(args.watch_ms))? {
            Some(status) => (false, status.code()),
            None => (true, None),
        }
    } else {
        let status = child.wait()?;
        (false, status.code())
    };

    let capture_result = backend.capture_managed_child(ManagedChildCapture {
        program,
        child_pid,
        alive,
        exit_code,
        cdp_endpoint: args.cdp.as_deref(),
        allow_remote_cdp: args.allow_remote_cdp,
        child_logs: buffer,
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
        "\"{}\" ({}) | ui={ui_count} logs={log_count} ({err_count} err) net={req_count} ({fail_count} fail, {sock_count} sock) storage={storage_count} | id={id} ({size_bytes}B)",
        snapshot.target.label, snapshot.target.kind
    );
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
}
