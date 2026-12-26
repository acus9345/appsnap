//! MCP tool definitions and execution logic (`appsnap_targets`, `appsnap_see`,
//! `appsnap_capture`, `appsnap_diff`, and `appsnap_logs`).

use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use appsnap_core::{
    CaptureOptions, DEFAULT_BUDGET_CHARS, DEFAULT_TIMEOUT_MS, LogLevel, MAX_FRAME_BYTES,
    MAX_VALUE_RENDER_CHARS, RenderOptions, SectionMask, Snapshot, SnapshotStore, TargetDescriptor,
    denylist, diff_snapshots, diff_snapshots_compact, diff_text_lines, filter_targets,
    redact_snapshot, render_diff, render_json, render_logs_text_with_warning, render_text,
    render_text_like, sanitize_agent_id,
};
use serde_json::{Map, Value, json};

use crate::backend::{CaptureRequest, LogsRequest, McpBackend};
use crate::protocol::{CallToolResult, ToolDefinition};

/// Maximum `watch_ms` accepted over MCP (5 minutes) to prevent runaway waits.
const MAX_WATCH_MS: u64 = 300_000;
/// Maximum `timeout_ms` accepted over MCP (5 minutes).
const MAX_TIMEOUT_MS: u64 = 300_000;

/// Error returned when a tool call fails argument validation (mapped to `-32602`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InvalidParamsError(pub(crate) String);

impl InvalidParamsError {
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// Returns the JSON Schema definitions for all 5 `appsnap` MCP tools.
#[must_use]
pub fn tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "appsnap_targets".to_string(),
            description: "List discoverable running app targets (CDP web/Electron/WebView2 targets and native desktop windows), excluding ADR-006 protected proxy processes.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "cdp_ports": {
                        "type": "array",
                        "items": { "type": "integer", "minimum": 1, "maximum": 65535 },
                        "description": "Optional extra loopback CDP ports to probe."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["text", "json"],
                        "default": "text",
                        "description": "Output format (`text` or `json`)."
                    }
                },
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "appsnap_see".to_string(),
            description: "Capture a running app's whole state (UI tree, logs, network, storage) as compact, character-budgeted text (or JSON / diff against the latest saved snapshot). Secret redaction is ON by default.".to_string(),
            input_schema: capture_tool_schema(true),
        },
        ToolDefinition {
            name: "appsnap_capture".to_string(),
            description: "Capture a running app's state, persist `.json` and `.txt` snapshots in the local snapshot store, and return the saved paths plus a compact 1-line summary. Secret redaction is ON by default.".to_string(),
            input_schema: capture_tool_schema(false),
        },
        ToolDefinition {
            name: "appsnap_diff".to_string(),
            description: "Compare two saved snapshots (by snapshot ID or `.json`/`.txt` file path) and return `unchanged` or concise `+`/`-`/`~` deltas.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "old": {
                        "type": "string",
                        "description": "Baseline snapshot ID or path to a saved `.json`/`.txt` snapshot."
                    },
                    "new": {
                        "type": "string",
                        "description": "Newer snapshot ID or path to a saved `.json`/`.txt` snapshot."
                    },
                    "sections": {
                        "oneOf": [
                            { "type": "string" },
                            { "type": "array", "items": { "type": "string" } }
                        ],
                        "description": "Sections to compare (e.g. \"ui,logs\" or [\"ui\", \"storage\"]). Defaults to all."
                    },
                    "budget": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Optional character budget for rendered diff output."
                    },
                    "full": {
                        "type": "boolean",
                        "default": false,
                        "description": "Disable diff character budget truncation, and list repeated log lines one by one."
                    },
                    "json": {
                        "type": "boolean",
                        "default": false,
                        "description": "Return structured JSON diff instead of compact text."
                    }
                },
                "required": ["old", "new"],
                "additionalProperties": false
            }),
        },
        ToolDefinition {
            name: "appsnap_logs".to_string(),
            description: "Read or incrementally tail logs (CDP console/exceptions and local `--log` files) with error/warning priority budgeting and secret redaction. Pass `since_last: true` to return only new lines since this agent's previous call (or `unchanged`).".to_string(),
            input_schema: logs_tool_schema(),
        },
    ]
}

fn logs_tool_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": "Target selector: window title substring, `cdp:<query>`, target ID, or executable name."
            },
            "cdp": {
                "type": "string",
                "description": "Explicit CDP endpoint (`port`, `host:port`, `http://...`, or `ws://...`)."
            },
            "allow_remote_cdp": {
                "type": "boolean",
                "default": false,
                "description": "Explicit opt-in to connect to non-loopback CDP endpoints."
            },
            "pid": {
                "type": "integer",
                "minimum": 1,
                "description": "Explicit native process ID."
            },
            "log_paths": {
                "type": "array",
                "items": { "type": "string" },
                "description": "Local log file paths to tail."
            },
            "since_last": {
                "type": "boolean",
                "default": false,
                "description": "Return only new log lines since this agent's previous call (or `unchanged`)."
            },
            "agent_id": {
                "type": "string",
                "default": "default",
                "description": "Agent identifier for per-agent cursor persistence under `~/.appsnap/cursors/`."
            },
            "watch_ms": {
                "type": "integer",
                "minimum": 0,
                "maximum": MAX_WATCH_MS,
                "default": 0,
                "description": "Milliseconds to collect live console events."
            },
            "budget": {
                "type": "integer",
                "minimum": 1,
                "default": DEFAULT_BUDGET_CHARS,
                "description": "Character budget for rendered `[logs]` output."
            },
            "full": {
                "type": "boolean",
                "default": false,
                "description": "Disable character budget truncation, and list repeated log lines one by one."
            },
            "json": {
                "type": "boolean",
                "default": false,
                "description": "Return structured JSON instead of compact text."
            },
            "timeout_ms": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_TIMEOUT_MS,
                "default": DEFAULT_TIMEOUT_MS,
                "description": "Per-collector timeout in milliseconds."
            },
            "redact": {
                "type": "boolean",
                "default": true,
                "description": "Redact secrets (tokens, cookies, API keys, JWTs). ON by default."
            }
        },
        "additionalProperties": false
    })
}

fn capture_tool_schema(include_diff_and_save: bool) -> Value {
    let mut props = Map::new();
    props.insert(
        "target".into(),
        json!({
            "type": "string",
            "description": "Target selector: window title substring, `cdp:<query>`, target ID, or executable name."
        }),
    );
    props.insert(
        "cdp".into(),
        json!({
            "type": "string",
            "description": "Explicit CDP endpoint (`port`, `host:port`, `http://...`, or `ws://...`)."
        }),
    );
    props.insert(
        "allow_remote_cdp".into(),
        json!({
            "type": "boolean",
            "default": false,
            "description": "Explicit opt-in to connect to non-loopback CDP endpoints."
        }),
    );
    props.insert(
        "pid".into(),
        json!({
            "type": "integer",
            "minimum": 1,
            "description": "Explicit native process ID."
        }),
    );
    props.insert(
        "sections".into(),
        json!({
            "oneOf": [
                { "type": "string" },
                { "type": "array", "items": { "type": "string" } }
            ],
            "description": "Sections to capture (`ui,logs,network,storage,metrics` or `all`)."
        }),
    );
    props.insert(
        "watch_ms".into(),
        json!({
            "type": "integer",
            "minimum": 0,
            "maximum": MAX_WATCH_MS,
            "default": 0,
            "description": "Milliseconds to collect live console/network events."
        }),
    );
    props.insert(
        "budget".into(),
        json!({
            "type": "integer",
            "minimum": 1,
            "default": DEFAULT_BUDGET_CHARS,
            "description": "Character budget for compact `.appsnap.txt` output."
        }),
    );
    props.insert(
        "full".into(),
        json!({
            "type": "boolean",
            "default": false,
            "description": "Disable character budget truncation, and list repeated log lines one by one."
        }),
    );
    if include_diff_and_save {
        props.insert(
            "diff".into(),
            json!({
                "type": "boolean",
                "default": false,
                "description": "Compare against the latest saved snapshot for the same target (saving baseline/latest)."
            }),
        );
        props.insert(
            "save".into(),
            json!({
                "type": "boolean",
                "default": false,
                "description": "Also persist the captured snapshot to the local snapshot store."
            }),
        );
    }
    props.insert(
        "json".into(),
        json!({
            "type": "boolean",
            "default": false,
            "description": "Return JSON output instead of compact text."
        }),
    );
    props.insert(
        "include_bodies".into(),
        json!({
            "type": "boolean",
            "default": false,
            "description": "Include truncated network response body previews."
        }),
    );
    props.insert(
        "log_paths".into(),
        json!({
            "type": "array",
            "items": { "type": "string" },
            "description": "Local log file paths to tail into `[logs]`."
        }),
    );
    props.insert(
        "storage_dirs".into(),
        json!({
            "type": "array",
            "items": { "type": "string" },
            "description": "Local app storage directories to inspect read-only into `[storage]`."
        }),
    );
    props.insert(
        "timeout_ms".into(),
        json!({
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_TIMEOUT_MS,
            "default": DEFAULT_TIMEOUT_MS,
            "description": "Per-collector timeout in milliseconds."
        }),
    );
    props.insert(
        "redact".into(),
        json!({
            "type": "boolean",
            "default": true,
            "description": "Redact secrets (tokens, cookies, API keys, JWTs). ON by default."
        }),
    );

    json!({
        "type": "object",
        "properties": Value::Object(props),
        "additionalProperties": false
    })
}

/// Dispatches a `tools/call` invocation to one of the 5 built-in tools.
pub(crate) fn dispatch_tool(
    name: &str,
    arguments: &Map<String, Value>,
    backend: &dyn McpBackend,
    store: &SnapshotStore,
) -> Result<CallToolResult, InvalidParamsError> {
    match name {
        "appsnap_targets" => handle_targets(arguments, backend),
        "appsnap_see" => handle_see(arguments, backend, store),
        "appsnap_capture" => handle_capture(arguments, backend, store),
        "appsnap_diff" => handle_diff(arguments, store),
        "appsnap_logs" => handle_logs(arguments, backend, store),
        other => Err(InvalidParamsError::new(format!("unknown tool `{other}`"))),
    }
}

fn handle_targets(
    args: &Map<String, Value>,
    backend: &dyn McpBackend,
) -> Result<CallToolResult, InvalidParamsError> {
    reject_unknown_keys(args, &["cdp_ports", "format"])?;

    let cdp_ports = parse_opt_u16_vec(args, "cdp_ports")?;
    let format = parse_opt_str(args, "format")?.unwrap_or("text");
    if format != "text" && format != "json" {
        return Err(InvalidParamsError::new(format!(
            "`format` must be `text` or `json`, got `{format}`"
        )));
    }

    let raw_targets = match backend.list_targets(&cdp_ports) {
        Ok(t) => t,
        Err(err) => return Ok(CallToolResult::error(err.to_string())),
    };
    // Defense-in-depth: always enforce ADR-006 denylist filtering.
    let targets = filter_targets(raw_targets);

    if format == "json" {
        return match serde_json::to_string_pretty(&targets) {
            Ok(s) => Ok(CallToolResult::text(s)),
            Err(err) => Ok(CallToolResult::error(format!(
                "failed to serialize targets: {err}"
            ))),
        };
    }

    Ok(CallToolResult::text(format_targets_text(&targets)))
}

fn format_targets_text(targets: &[TargetDescriptor]) -> String {
    if targets.is_empty() {
        return "(no targets found; try `appsnap_see` with `pid`, `cdp`, `log_paths`, or `storage_dirs`)".to_string();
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

struct ParsedCaptureArgs {
    request: CaptureRequest,
    diff: bool,
    save: bool,
    json: bool,
}

fn parse_capture_args(
    args: &Map<String, Value>,
    allow_diff_and_save: bool,
) -> Result<ParsedCaptureArgs, InvalidParamsError> {
    let allowed: &[&str] = if allow_diff_and_save {
        &[
            "target",
            "cdp",
            "allow_remote_cdp",
            "pid",
            "sections",
            "watch_ms",
            "budget",
            "full",
            "diff",
            "save",
            "json",
            "include_bodies",
            "log_paths",
            "storage_dirs",
            "timeout_ms",
            "redact",
        ]
    } else {
        &[
            "target",
            "cdp",
            "allow_remote_cdp",
            "pid",
            "sections",
            "watch_ms",
            "budget",
            "full",
            "json",
            "include_bodies",
            "log_paths",
            "storage_dirs",
            "timeout_ms",
            "redact",
        ]
    };
    reject_unknown_keys(args, allowed)?;

    let target = parse_opt_str(args, "target")?.map(str::to_string);
    let cdp_endpoint = parse_opt_str(args, "cdp")?.map(str::to_string);
    let allow_remote_cdp = parse_opt_bool(args, "allow_remote_cdp")?.unwrap_or(false);
    let pid = parse_opt_u32_nonzero(args, "pid")?;
    let sections = parse_opt_sections(args, "sections")?;
    let watch_ms = parse_opt_u64(args, "watch_ms")?.unwrap_or(0);
    if watch_ms > MAX_WATCH_MS {
        return Err(InvalidParamsError::new(format!(
            "`watch_ms` must be <= {MAX_WATCH_MS}"
        )));
    }
    let full = parse_opt_bool(args, "full")?.unwrap_or(false);
    let budget = parse_opt_usize_nonzero(args, "budget")?;
    let budget_chars = if full {
        None
    } else {
        Some(budget.unwrap_or(DEFAULT_BUDGET_CHARS))
    };
    let diff = if allow_diff_and_save {
        parse_opt_bool(args, "diff")?.unwrap_or(false)
    } else {
        false
    };
    let save = if allow_diff_and_save {
        parse_opt_bool(args, "save")?.unwrap_or(false)
    } else {
        false
    };
    let json = parse_opt_bool(args, "json")?.unwrap_or(false);
    let include_bodies = parse_opt_bool(args, "include_bodies")?.unwrap_or(false);
    let log_paths = parse_opt_path_vec(args, "log_paths")?;
    let storage_dirs = parse_opt_path_vec(args, "storage_dirs")?;
    let timeout_ms = parse_opt_u64(args, "timeout_ms")?.unwrap_or(DEFAULT_TIMEOUT_MS);
    if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(InvalidParamsError::new(format!(
            "`timeout_ms` must be between 1 and {MAX_TIMEOUT_MS}"
        )));
    }
    // Redaction is strictly ON by default unless the caller explicitly opts out.
    let redact = parse_opt_bool(args, "redact")?.unwrap_or(true);

    let options = CaptureOptions {
        sections,
        watch_ms,
        budget_chars,
        redact,
        include_bodies,
        log_paths,
        storage_dirs,
        timeout_ms,
    };

    Ok(ParsedCaptureArgs {
        request: CaptureRequest {
            target,
            cdp_endpoint,
            allow_remote_cdp,
            pid,
            options,
        },
        diff,
        save,
        json,
    })
}

fn execute_capture(request: &CaptureRequest, backend: &dyn McpBackend) -> Result<Snapshot, String> {
    // Pre-capture ADR-006 denylist validation.
    if let Some(target) = request.target.as_deref() {
        if denylist::is_denied_text(target) {
            return Err(format!(
                "refused to inspect ADR-006 denied target `{target}`: protected by ADR-006 proxy denylist"
            ));
        }
    }
    if let Some(ep) = request.cdp_endpoint.as_deref() {
        if denylist::is_denied_text(ep) {
            return Err(format!(
                "refused to inspect ADR-006 denied target `{ep}`: protected by ADR-006 proxy denylist"
            ));
        }
    }
    for path in &request.options.log_paths {
        denylist::check_path(path).map_err(|e| e.to_string())?;
    }
    for path in &request.options.storage_dirs {
        denylist::check_path(path).map_err(|e| e.to_string())?;
    }

    let mut snapshot = backend
        .capture_snapshot(request)
        .map_err(|e| e.to_string())?;

    // Post-capture defense-in-depth: ADR-006 check, hard caps, and default-on redaction.
    denylist::check_target_meta(&snapshot.target).map_err(|e| e.to_string())?;
    snapshot.enforce_caps();
    if request.options.redact {
        redact_snapshot(&mut snapshot);
    } else {
        snapshot.redacted = false;
    }

    Ok(snapshot)
}

fn handle_see(
    args: &Map<String, Value>,
    backend: &dyn McpBackend,
    store: &SnapshotStore,
) -> Result<CallToolResult, InvalidParamsError> {
    let parsed = parse_capture_args(args, true)?;
    let snapshot = match execute_capture(&parsed.request, backend) {
        Ok(s) => s,
        Err(msg) => return Ok(CallToolResult::error(msg)),
    };

    let render_opts = RenderOptions {
        sections: parsed.request.options.sections,
        budget_chars: parsed.request.options.budget_chars,
        ..RenderOptions::default()
    };

    let (output, should_save_for_diff) = if parsed.diff {
        let target_key = snapshot.target.target_key();
        match store.latest_for_target(&target_key) {
            Ok(Some((_entry, prev))) => {
                let diff = if parsed.json || parsed.request.options.budget_chars.is_none() {
                    diff_snapshots(&prev, &snapshot, parsed.request.options.sections)
                } else {
                    diff_snapshots_compact(&prev, &snapshot, parsed.request.options.sections)
                };
                let changed = !diff.is_unchanged();
                let rendered = if parsed.json {
                    match serde_json::to_string_pretty(&diff) {
                        Ok(s) => s,
                        Err(err) => {
                            return Ok(CallToolResult::error(format!(
                                "failed to serialize diff: {err}"
                            )));
                        }
                    }
                } else {
                    render_diff(&diff, parsed.request.options.budget_chars)
                };
                (rendered, changed)
            }
            Ok(None) => {
                let rendered = if parsed.json {
                    match render_json(&snapshot, true) {
                        Ok(s) => s,
                        Err(err) => {
                            return Ok(CallToolResult::error(format!(
                                "failed to serialize snapshot: {err}"
                            )));
                        }
                    }
                } else {
                    let body = render_text(&snapshot, &render_opts);
                    format!(
                        "# diff: no previous snapshot for \"{target_key}\"; saved baseline\n{body}"
                    )
                };
                (rendered, true)
            }
            Err(err) => {
                return Ok(CallToolResult::error(format!(
                    "failed to query snapshot history: {err}"
                )));
            }
        }
    } else if parsed.json {
        let rendered = match render_json(&snapshot, true) {
            Ok(s) => s,
            Err(err) => {
                return Ok(CallToolResult::error(format!(
                    "failed to serialize snapshot: {err}"
                )));
            }
        };
        (rendered, false)
    } else {
        (render_text(&snapshot, &render_opts), false)
    };

    if parsed.save || should_save_for_diff {
        let rendered_txt = render_text(&snapshot, &render_opts);
        if let Err(err) = store.save(&snapshot, &rendered_txt) {
            return Ok(CallToolResult::error(format!(
                "captured snapshot but failed to save: {err}"
            )));
        }
    }

    Ok(CallToolResult::text(output))
}

fn handle_logs(
    args: &Map<String, Value>,
    backend: &dyn McpBackend,
    store: &SnapshotStore,
) -> Result<CallToolResult, InvalidParamsError> {
    reject_unknown_keys(
        args,
        &[
            "target",
            "cdp",
            "allow_remote_cdp",
            "pid",
            "log_paths",
            "since_last",
            "agent_id",
            "watch_ms",
            "budget",
            "full",
            "json",
            "timeout_ms",
            "redact",
        ],
    )?;

    let target = parse_opt_str(args, "target")?.map(str::to_string);
    let cdp_endpoint = parse_opt_str(args, "cdp")?.map(str::to_string);
    let allow_remote_cdp = parse_opt_bool(args, "allow_remote_cdp")?.unwrap_or(false);
    let pid = parse_opt_u32_nonzero(args, "pid")?;
    let log_paths = parse_opt_path_vec(args, "log_paths")?;
    let since_last = parse_opt_bool(args, "since_last")?.unwrap_or(false);
    let agent_id = match parse_opt_str(args, "agent_id")? {
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err(InvalidParamsError::new(
                    "argument `agent_id` must not be empty",
                ));
            }
            sanitize_agent_id(raw).map_err(|e| InvalidParamsError::new(e.to_string()))?;
            Some(raw.trim().to_string())
        }
        None => None,
    };
    let watch_ms = parse_opt_u64(args, "watch_ms")?.unwrap_or(0);
    if watch_ms > MAX_WATCH_MS {
        return Err(InvalidParamsError::new(format!(
            "`watch_ms` must be <= {MAX_WATCH_MS}"
        )));
    }
    let full = parse_opt_bool(args, "full")?.unwrap_or(false);
    let budget = parse_opt_usize_nonzero(args, "budget")?;
    let budget_chars = if full {
        None
    } else {
        Some(budget.unwrap_or(DEFAULT_BUDGET_CHARS))
    };
    let json_output = parse_opt_bool(args, "json")?.unwrap_or(false);
    let timeout_ms = parse_opt_u64(args, "timeout_ms")?.unwrap_or(DEFAULT_TIMEOUT_MS);
    if timeout_ms == 0 || timeout_ms > MAX_TIMEOUT_MS {
        return Err(InvalidParamsError::new(format!(
            "`timeout_ms` must be between 1 and {MAX_TIMEOUT_MS}"
        )));
    }
    let redact = parse_opt_bool(args, "redact")?.unwrap_or(true);

    let request = LogsRequest {
        target,
        cdp_endpoint,
        allow_remote_cdp,
        pid,
        log_paths,
        since_last,
        agent_id,
        watch_ms,
        budget_chars,
        redact,
        timeout_ms,
    };

    if let Some(target) = request.target.as_deref()
        && denylist::is_denied_text(target)
    {
        return Ok(CallToolResult::error(format!(
            "refused to inspect ADR-006 denied target `{target}`: protected by ADR-006 proxy denylist"
        )));
    }
    if let Some(ep) = request.cdp_endpoint.as_deref()
        && denylist::is_denied_text(ep)
    {
        return Ok(CallToolResult::error(format!(
            "refused to inspect ADR-006 denied target `{ep}`: protected by ADR-006 proxy denylist"
        )));
    }
    for path in &request.log_paths {
        if let Err(err) = denylist::check_path(path) {
            return Ok(CallToolResult::error(err.to_string()));
        }
    }

    let batch = match backend.collect_logs(&request, store) {
        Ok(b) => b,
        Err(err) => return Ok(CallToolResult::error(err.to_string())),
    };

    if json_output {
        return match serde_json::to_string_pretty(&batch) {
            Ok(s) => Ok(CallToolResult::text(s)),
            Err(err) => Ok(CallToolResult::error(format!(
                "failed to serialize logs: {err}"
            ))),
        };
    }

    if request.since_last && batch.logs.entries.is_empty() {
        return Ok(CallToolResult::text("unchanged"));
    }

    let output = render_logs_text_with_warning(
        &batch.logs,
        batch.redacted,
        batch.reset_reason.as_deref(),
        request.budget_chars,
        MAX_VALUE_RENDER_CHARS,
    );
    Ok(CallToolResult::text(output))
}

fn handle_capture(
    args: &Map<String, Value>,
    backend: &dyn McpBackend,
    store: &SnapshotStore,
) -> Result<CallToolResult, InvalidParamsError> {
    let parsed = parse_capture_args(args, false)?;
    let snapshot = match execute_capture(&parsed.request, backend) {
        Ok(s) => s,
        Err(msg) => return Ok(CallToolResult::error(msg)),
    };

    let render_opts = RenderOptions {
        sections: parsed.request.options.sections,
        budget_chars: parsed.request.options.budget_chars,
        ..RenderOptions::default()
    };
    let rendered = render_text(&snapshot, &render_opts);

    let saved = match store.save(&snapshot, &rendered) {
        Ok(s) => s,
        Err(err) => {
            return Ok(CallToolResult::error(format!(
                "failed to save snapshot: {err}"
            )));
        }
    };

    let summary = build_one_line_summary(&snapshot, &saved.id, saved.size_bytes);
    if parsed.json {
        let payload = json!({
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
        return match serde_json::to_string_pretty(&payload) {
            Ok(s) => Ok(CallToolResult::text(s)),
            Err(err) => Ok(CallToolResult::error(format!(
                "failed to serialize capture result: {err}"
            ))),
        };
    }

    let text = format!(
        "saved: {}\njson: {}\nsummary: {summary}",
        saved.txt_path.display(),
        saved.json_path.display(),
    );
    Ok(CallToolResult::text(text))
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
            appsnap_core::format_bytes(cur.memory_bytes),
            cur.open_sockets
        );
    }
    let _ = write!(line, " | id={id} ({size_bytes}B)");
    if !snapshot.redacted {
        line.push_str(" | [WARNING: redaction disabled]");
    }
    line
}

enum LoadedSnapshot {
    Structured(Box<Snapshot>),
    Text(String),
}

fn handle_diff(
    args: &Map<String, Value>,
    store: &SnapshotStore,
) -> Result<CallToolResult, InvalidParamsError> {
    reject_unknown_keys(args, &["old", "new", "sections", "budget", "full", "json"])?;

    let old_ref = parse_required_str(args, "old")?;
    let new_ref = parse_required_str(args, "new")?;
    let sections = parse_opt_sections(args, "sections")?;
    let full = parse_opt_bool(args, "full")?.unwrap_or(false);
    let budget = parse_opt_usize_nonzero(args, "budget")?;
    let budget_chars = if full { None } else { budget };
    let json_output = parse_opt_bool(args, "json")?.unwrap_or(false);

    let old_loaded = match load_snapshot_ref(store, old_ref) {
        Ok(s) => s,
        Err(msg) => return Ok(CallToolResult::error(msg)),
    };
    let new_loaded = match load_snapshot_ref(store, new_ref) {
        Ok(s) => s,
        Err(msg) => return Ok(CallToolResult::error(msg)),
    };

    match (old_loaded, new_loaded) {
        (LoadedSnapshot::Structured(old_snap), LoadedSnapshot::Structured(new_snap)) => {
            let diff = if json_output || full {
                diff_snapshots(&old_snap, &new_snap, sections)
            } else {
                diff_snapshots_compact(&old_snap, &new_snap, sections)
            };
            if json_output {
                match serde_json::to_string_pretty(&diff) {
                    Ok(s) => Ok(CallToolResult::text(s)),
                    Err(err) => Ok(CallToolResult::error(format!(
                        "failed to serialize diff: {err}"
                    ))),
                }
            } else {
                Ok(CallToolResult::text(render_diff(&diff, budget_chars)))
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
            if json_output {
                let payload = json!({
                    "unchanged": output == "unchanged",
                    "diff": output,
                });
                match serde_json::to_string_pretty(&payload) {
                    Ok(s) => Ok(CallToolResult::text(s)),
                    Err(err) => Ok(CallToolResult::error(format!(
                        "failed to serialize diff: {err}"
                    ))),
                }
            } else {
                Ok(CallToolResult::text(output))
            }
        }
    }
}

fn load_snapshot_ref(store: &SnapshotStore, reference: &str) -> Result<LoadedSnapshot, String> {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return Err("snapshot reference must not be empty".to_string());
    }
    if trimmed.contains('\0') {
        return Err("snapshot reference must not contain NUL bytes".to_string());
    }

    let path = resolve_snapshot_path(store, trimmed)?;
    denylist::check_path(&path).map_err(|e| e.to_string())?;

    let meta = fs::symlink_metadata(&path)
        .map_err(|e| format!("failed to read snapshot `{}`: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "snapshot `{}` is not a regular file",
            path.display()
        ));
    }
    if meta.len() > MAX_FRAME_BYTES as u64 {
        return Err(format!(
            "snapshot `{}` exceeds maximum readable size of {} bytes",
            path.display(),
            MAX_FRAME_BYTES
        ));
    }

    let file = fs::File::open(&path)
        .map_err(|e| format!("failed to read snapshot `{}`: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take((MAX_FRAME_BYTES as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("failed to read snapshot `{}`: {e}", path.display()))?;
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(format!(
            "snapshot `{}` exceeds maximum readable size of {} bytes",
            path.display(),
            MAX_FRAME_BYTES
        ));
    }

    let is_json_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));

    if is_json_ext {
        let snap: Snapshot = serde_json::from_slice(&bytes)
            .map_err(|e| format!("invalid snapshot JSON in `{}`: {e}", path.display()))?;
        denylist::check_target_meta(&snap.target).map_err(|e| e.to_string())?;
        return Ok(LoadedSnapshot::Structured(Box::new(snap)));
    }

    // Try structured JSON first if it starts with '{', otherwise fall back to text.
    if let Ok(snap) = serde_json::from_slice::<Snapshot>(&bytes) {
        denylist::check_target_meta(&snap.target).map_err(|e| e.to_string())?;
        return Ok(LoadedSnapshot::Structured(Box::new(snap)));
    }

    let text = String::from_utf8(bytes)
        .map_err(|e| format!("snapshot `{}` is not valid UTF-8: {e}", path.display()))?;
    // Prevent arbitrary file exfiltration: plain-text diffs only accept genuine
    // appsnap text snapshots (`# appsnap ...` header).
    let stripped = text.trim_start_matches('\u{feff}');
    if !stripped.starts_with("# appsnap ") {
        return Err(format!(
            "`{}` is not a valid appsnap snapshot (expected Snapshot JSON or `# appsnap ` text header)",
            path.display()
        ));
    }
    if let Some(header) = stripped.lines().next()
        && denylist::is_denied_text(header)
    {
        return Err(format!(
            "refused to read ADR-006 denied snapshot `{}`: protected by ADR-006 proxy denylist",
            path.display()
        ));
    }
    Ok(LoadedSnapshot::Text(text))
}

fn resolve_snapshot_path(store: &SnapshotStore, reference: &str) -> Result<PathBuf, String> {
    if !reference.contains('\0') {
        let direct = Path::new(reference);
        if fs::symlink_metadata(direct).is_ok() {
            return Ok(direct.to_path_buf());
        }
    }

    // If the reference looks like a bare snapshot ID (no path separators / traversal),
    // resolve inside `<store>/snapshots/`.
    if is_safe_snapshot_id(reference) {
        let dir = store.snapshots_dir();
        let json_candidate = dir.join(format!("{reference}.json"));
        if json_candidate.exists() {
            return Ok(json_candidate);
        }
        let txt_candidate = dir.join(format!("{reference}.txt"));
        if txt_candidate.exists() {
            return Ok(txt_candidate);
        }
        let appsnap_txt_candidate = dir.join(format!("{reference}.appsnap.txt"));
        if appsnap_txt_candidate.exists() {
            return Ok(appsnap_txt_candidate);
        }
    }

    // Return the original path so the caller reports a clear not-found error.
    Ok(PathBuf::from(reference))
}

fn is_safe_snapshot_id(id: &str) -> bool {
    !id.is_empty()
        && !id.contains("..")
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains('\0')
        && !id.contains(':')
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

fn reject_unknown_keys(
    args: &Map<String, Value>,
    allowed: &[&str],
) -> Result<(), InvalidParamsError> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(InvalidParamsError::new(format!("unknown argument `{key}`")));
        }
    }
    Ok(())
}

fn parse_required_str<'a>(
    args: &'a Map<String, Value>,
    key: &str,
) -> Result<&'a str, InvalidParamsError> {
    let val = args
        .get(key)
        .ok_or_else(|| InvalidParamsError::new(format!("missing required argument `{key}`")))?;
    let s = val
        .as_str()
        .ok_or_else(|| InvalidParamsError::new(format!("argument `{key}` must be a string")))?;
    if s.trim().is_empty() {
        return Err(InvalidParamsError::new(format!(
            "argument `{key}` must not be empty"
        )));
    }
    Ok(s)
}

fn parse_opt_str<'a>(
    args: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, InvalidParamsError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(InvalidParamsError::new(format!(
            "argument `{key}` must be a string"
        ))),
    }
}

fn parse_opt_bool(
    args: &Map<String, Value>,
    key: &str,
) -> Result<Option<bool>, InvalidParamsError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(InvalidParamsError::new(format!(
            "argument `{key}` must be a boolean"
        ))),
    }
}

fn parse_opt_u64(args: &Map<String, Value>, key: &str) -> Result<Option<u64>, InvalidParamsError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_u64().map(Some).ok_or_else(|| {
            InvalidParamsError::new(format!("argument `{key}` must be a non-negative integer"))
        }),
        Some(_) => Err(InvalidParamsError::new(format!(
            "argument `{key}` must be a non-negative integer"
        ))),
    }
}

fn parse_opt_u32_nonzero(
    args: &Map<String, Value>,
    key: &str,
) -> Result<Option<u32>, InvalidParamsError> {
    let Some(raw) = parse_opt_u64(args, key)? else {
        return Ok(None);
    };
    if raw == 0 || raw > u64::from(u32::MAX) {
        return Err(InvalidParamsError::new(format!(
            "argument `{key}` must be an integer between 1 and {}",
            u32::MAX
        )));
    }
    Ok(Some(raw as u32))
}

fn parse_opt_usize_nonzero(
    args: &Map<String, Value>,
    key: &str,
) -> Result<Option<usize>, InvalidParamsError> {
    let Some(raw) = parse_opt_u64(args, key)? else {
        return Ok(None);
    };
    if raw == 0 {
        return Err(InvalidParamsError::new(format!(
            "argument `{key}` must be >= 1"
        )));
    }
    usize::try_from(raw)
        .map(Some)
        .map_err(|_| InvalidParamsError::new(format!("argument `{key}` is out of range")))
}

fn parse_opt_u16_vec(args: &Map<String, Value>, key: &str) -> Result<Vec<u16>, InvalidParamsError> {
    let Some(val) = args.get(key) else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val.as_array().ok_or_else(|| {
        InvalidParamsError::new(format!("argument `{key}` must be an array of ports"))
    })?;
    let mut ports = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(n) = item.as_u64() else {
            return Err(InvalidParamsError::new(format!(
                "every entry in `{key}` must be a port integer (1..=65535)"
            )));
        };
        if n == 0 || n > u64::from(u16::MAX) {
            return Err(InvalidParamsError::new(format!(
                "port `{n}` in `{key}` must be between 1 and 65535"
            )));
        }
        ports.push(n as u16);
    }
    Ok(ports)
}

fn parse_opt_path_vec(
    args: &Map<String, Value>,
    key: &str,
) -> Result<Vec<PathBuf>, InvalidParamsError> {
    let Some(val) = args.get(key) else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let arr = val.as_array().ok_or_else(|| {
        InvalidParamsError::new(format!("argument `{key}` must be an array of file paths"))
    })?;
    let mut paths = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(InvalidParamsError::new(format!(
                "every entry in `{key}` must be a string path"
            )));
        };
        if s.trim().is_empty() {
            return Err(InvalidParamsError::new(format!(
                "entries in `{key}` must not be empty"
            )));
        }
        paths.push(PathBuf::from(s));
    }
    Ok(paths)
}

fn parse_opt_sections(
    args: &Map<String, Value>,
    key: &str,
) -> Result<SectionMask, InvalidParamsError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(SectionMask::all()),
        Some(Value::String(s)) => SectionMask::from_csv(s).map_err(InvalidParamsError::new),
        Some(Value::Array(arr)) => {
            if arr.is_empty() {
                return Err(InvalidParamsError::new(
                    "argument `sections` array must not be empty",
                ));
            }
            let mut parts = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(InvalidParamsError::new(
                        "every entry in `sections` must be a string",
                    ));
                };
                parts.push(s);
            }
            SectionMask::from_csv(&parts.join(",")).map_err(InvalidParamsError::new)
        }
        Some(_) => Err(InvalidParamsError::new(
            "argument `sections` must be a comma-separated string or array of strings",
        )),
    }
}
