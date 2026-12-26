//! `clap` command-line argument definitions for `appsnap`.

use std::path::PathBuf;

use appsnap_core::{
    CaptureOptions, DEFAULT_BUDGET_CHARS, DEFAULT_GC_MAX_AGE_DAYS, DEFAULT_TIMEOUT_MS, SectionMask,
};
use appsnap_mcp::{CaptureRequest, LogsRequest};
use clap::{Args, Parser, Subcommand};

/// Default GC storage cap in MiB (`200`).
pub const DEFAULT_GC_MAX_MB: u64 = 200;
/// Default poll interval in milliseconds for `appsnap logs --follow`.
pub const DEFAULT_FOLLOW_POLL_MS: u64 = 100;

/// Capture a running app's whole state (UI tree, logs, network, storage) as one
/// compact, redacted, diffable text file for AI agents.
#[derive(Debug, Parser)]
#[command(name = "appsnap", version, about, propagate_version = true)]
pub struct Cli {
    /// Override the snapshot store directory (defaults to `~/.appsnap`).
    #[arg(
        long = "store",
        env = "APPSNAP_HOME",
        global = true,
        value_name = "DIR"
    )]
    pub store_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Capture a target and print compact budgeted `.appsnap.txt` (or JSON / diff).
    See(SeeArgs),

    /// Capture a target, save `.json` + `.txt` snapshots, and print paths + 1-line summary.
    Capture(CaptureArgs),

    /// Compare two saved snapshots (by snapshot ID or `.json`/`.txt` file path).
    Diff(DiffArgs),

    /// List discoverable CDP targets and visible desktop windows (excluding ADR-006 denylist).
    Targets(TargetsArgs),

    /// Spawn a command, tee stdout/stderr into `[logs]`, and snapshot on `--watch` or exit.
    Run(RunArgs),

    /// Stream (`--follow`) or incrementally read (`--since-last`) `[logs]` from CDP, files, or a command.
    Logs(LogsArgs),

    /// List recently saved snapshots in the local store.
    History(HistoryArgs),

    /// Prune old or oversized snapshots from the local store.
    Gc(GcArgs),

    /// Sample or follow process-tree metrics (`[metrics]`), reporting meaningful changes.
    Metrics(MetricsArgs),

    /// Start the stdio JSON-RPC 2.0 MCP server (`appsnap_targets`, `appsnap_see`, `appsnap_capture`, `appsnap_diff`, `appsnap_logs`).
    Mcp,
}

/// Shared capture flags used by `see` and `capture`.
#[derive(Debug, Clone, Args)]
pub struct CaptureFlags {
    /// Target selector: window title substring, `cdp:<query>`, `http://`/`ws://`, target ID, or exe name.
    pub target: Option<String>,

    /// Explicit CDP endpoint (`port`, `host:port`, `http://...`, or `ws://...`).
    #[arg(long = "cdp", value_name = "ENDPOINT")]
    pub cdp: Option<String>,

    /// Explicitly allow non-loopback CDP hosts (disabled by default).
    #[arg(long = "allow-remote-cdp")]
    pub allow_remote_cdp: bool,

    /// Explicit native OS process ID.
    #[arg(long = "pid", value_name = "PID", value_parser = parse_nonzero_u32)]
    pub pid: Option<u32>,

    /// Local log file path to tail into `[logs]` (repeatable).
    #[arg(long = "log", alias = "log-path", value_name = "PATH")]
    pub log_paths: Vec<PathBuf>,

    /// Local app storage directory to inspect read-only into `[storage]` (repeatable).
    #[arg(long = "storage-dir", value_name = "PATH")]
    pub storage_dirs: Vec<PathBuf>,

    /// Comma-separated sections to capture (`ui,logs,network,storage,metrics` or `all`).
    #[arg(long = "sections", alias = "section", value_name = "LIST")]
    pub sections: Vec<String>,

    /// Milliseconds to collect live console/network events before snapshotting.
    #[arg(long = "watch", default_value_t = 0, value_name = "MS")]
    pub watch_ms: u64,

    /// Per-collector timeout in milliseconds.
    #[arg(
        long = "timeout",
        default_value_t = DEFAULT_TIMEOUT_MS,
        value_name = "MS",
        value_parser = parse_nonzero_u64
    )]
    pub timeout_ms: u64,

    /// Character budget for compact `.appsnap.txt` rendering.
    #[arg(
        long = "budget",
        default_value_t = DEFAULT_BUDGET_CHARS,
        value_name = "CHARS",
        value_parser = parse_nonzero_usize
    )]
    pub budget: usize,

    /// Disable character budget truncation, and list repeated log lines one by one.
    #[arg(long = "full")]
    pub full: bool,

    /// Output canonical JSON instead of compact `.appsnap.txt`.
    #[arg(long = "json")]
    pub json: bool,

    /// Include truncated network response body previews (CDP only).
    #[arg(long = "bodies")]
    pub bodies: bool,

    /// Disable secret value redaction (prints `[WARNING: redaction disabled]`).
    #[arg(long = "no-redact")]
    pub no_redact: bool,
}

impl CaptureFlags {
    /// Parses `--sections` into a [`SectionMask`].
    pub fn section_mask(&self) -> Result<SectionMask, String> {
        parse_sections_arg(&self.sections)
    }

    /// Returns the effective character budget (`None` when `--full` is set).
    #[must_use]
    pub fn budget_chars(&self) -> Option<usize> {
        if self.full { None } else { Some(self.budget) }
    }

    /// Converts CLI flags into a shared [`CaptureRequest`].
    pub fn to_capture_request(&self) -> Result<CaptureRequest, String> {
        let sections = self.section_mask()?;
        let options = CaptureOptions {
            sections,
            watch_ms: self.watch_ms,
            budget_chars: self.budget_chars(),
            redact: !self.no_redact,
            include_bodies: self.bodies,
            log_paths: self.log_paths.clone(),
            storage_dirs: self.storage_dirs.clone(),
            timeout_ms: self.timeout_ms,
        };
        Ok(CaptureRequest {
            target: self.target.clone(),
            cdp_endpoint: self.cdp.clone(),
            allow_remote_cdp: self.allow_remote_cdp,
            pid: self.pid,
            options,
        })
    }
}

#[derive(Debug, Clone, Args)]
pub struct SeeArgs {
    #[command(flatten)]
    pub capture: CaptureFlags,

    /// Compare against the latest saved snapshot for the same target (saving baseline/latest).
    #[arg(long = "diff")]
    pub diff: bool,

    /// Also persist the captured snapshot into the local store.
    #[arg(long = "save")]
    pub save: bool,

    /// Also write the rendered output to this file path.
    #[arg(long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct CaptureArgs {
    #[command(flatten)]
    pub capture: CaptureFlags,

    /// Also write the captured `.appsnap.txt` (or JSON) to this file path.
    #[arg(long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct DiffArgs {
    /// Baseline snapshot ID or path to a saved `.json`/`.txt` snapshot.
    pub old: String,

    /// Newer snapshot ID or path to a saved `.json`/`.txt` snapshot.
    pub new: String,

    /// Comma-separated sections to compare (`ui,logs,network,storage,metrics` or `all`).
    #[arg(long = "sections", alias = "section", value_name = "LIST")]
    pub sections: Vec<String>,

    /// Optional character budget for rendered diff output.
    #[arg(long = "budget", value_name = "CHARS", value_parser = parse_nonzero_usize)]
    pub budget: Option<usize>,

    /// Disable diff character budget truncation, and list repeated log lines one by one.
    #[arg(long = "full")]
    pub full: bool,

    /// Output structured JSON diff instead of compact text.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct TargetsArgs {
    /// Local loopback CDP port(s) to probe (repeatable or comma-separated).
    #[arg(long = "cdp", value_name = "PORT")]
    pub cdp_ports: Vec<String>,

    /// Per-port CDP probe timeout in milliseconds.
    #[arg(
        long = "timeout",
        default_value_t = appsnap_cdp::DEFAULT_PROBE_TIMEOUT_MS,
        value_name = "MS",
        value_parser = parse_nonzero_u64
    )]
    pub timeout_ms: u64,

    /// Output JSON instead of text.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    /// Write the captured snapshot to this file path instead of stdout.
    #[arg(long = "out", value_name = "PATH")]
    pub out: Option<PathBuf>,

    /// Capture while the child is running after this delay (ms); `0` captures on child exit.
    #[arg(long = "watch", default_value_t = 0, value_name = "MS")]
    pub watch_ms: u64,

    /// Explicit CDP endpoint to attach while capturing the child.
    #[arg(long = "cdp", value_name = "ENDPOINT")]
    pub cdp: Option<String>,

    /// Explicitly allow non-loopback CDP hosts (disabled by default).
    #[arg(long = "allow-remote-cdp")]
    pub allow_remote_cdp: bool,

    /// Additional local log file path to tail into `[logs]` (repeatable).
    #[arg(long = "log", alias = "log-path", value_name = "PATH")]
    pub log_paths: Vec<PathBuf>,

    /// Local app storage directory to inspect read-only into `[storage]` (repeatable).
    #[arg(long = "storage-dir", value_name = "PATH")]
    pub storage_dirs: Vec<PathBuf>,

    /// Comma-separated sections to capture (`ui,logs,network,storage,metrics` or `all`).
    #[arg(long = "sections", alias = "section", value_name = "LIST")]
    pub sections: Vec<String>,

    /// Per-collector timeout in milliseconds.
    #[arg(
        long = "timeout",
        default_value_t = DEFAULT_TIMEOUT_MS,
        value_name = "MS",
        value_parser = parse_nonzero_u64
    )]
    pub timeout_ms: u64,

    /// Character budget for compact `.appsnap.txt` rendering.
    #[arg(
        long = "budget",
        default_value_t = DEFAULT_BUDGET_CHARS,
        value_name = "CHARS",
        value_parser = parse_nonzero_usize
    )]
    pub budget: usize,

    /// Disable character budget truncation, and list repeated log lines one by one.
    #[arg(long = "full")]
    pub full: bool,

    /// Also persist the captured snapshot into the local store.
    #[arg(long = "save")]
    pub save: bool,

    /// Output canonical JSON instead of compact `.appsnap.txt`.
    #[arg(long = "json")]
    pub json: bool,

    /// Include truncated network response body previews (CDP only).
    #[arg(long = "bodies")]
    pub bodies: bool,

    /// Disable secret value redaction (prints `[WARNING: redaction disabled]`).
    #[arg(long = "no-redact")]
    pub no_redact: bool,

    /// Do not mirror child stdout/stderr to the terminal (still captured into `[logs]`).
    #[arg(long = "quiet")]
    pub quiet: bool,

    /// Stream incremental `[logs]` lines as the child runs instead of waiting for exit.
    #[arg(long = "follow")]
    pub follow: bool,

    /// Command and arguments to execute (pass after `--`).
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Args)]
pub struct LogsArgs {
    /// Target selector: window title substring, `cdp:<query>`, `http://`/`ws://`, target ID, or exe name.
    pub target: Option<String>,

    /// Explicit CDP endpoint (`port`, `host:port`, `http://...`, or `ws://...`).
    #[arg(long = "cdp", value_name = "ENDPOINT")]
    pub cdp: Option<String>,

    /// Explicitly allow non-loopback CDP hosts (disabled by default).
    #[arg(long = "allow-remote-cdp")]
    pub allow_remote_cdp: bool,

    /// Explicit native OS process ID.
    #[arg(long = "pid", value_name = "PID", value_parser = parse_nonzero_u32)]
    pub pid: Option<u32>,

    /// Local log file path to tail into `[logs]` (repeatable).
    #[arg(long = "log", alias = "log-path", value_name = "PATH")]
    pub log_paths: Vec<PathBuf>,

    /// Stream new log lines as they arrive.
    #[arg(long = "follow")]
    pub follow: bool,

    /// Return only new log lines since this agent's previous call (or `unchanged`).
    #[arg(long = "since-last")]
    pub since_last: bool,

    /// Agent identifier for per-agent cursor persistence under `~/.appsnap/cursors/`.
    #[arg(long = "agent", env = "APPSNAP_AGENT", value_name = "ID")]
    pub agent: Option<String>,

    /// In one-shot/`--since-last`: ms to collect CDP events; in `--follow`: exit after ms (`0` = until exit/Ctrl+C).
    #[arg(long = "watch", default_value_t = 0, value_name = "MS")]
    pub watch_ms: u64,

    /// Poll interval in milliseconds for `--follow` mode.
    #[arg(
        long = "poll-ms",
        default_value_t = DEFAULT_FOLLOW_POLL_MS,
        value_name = "MS",
        value_parser = parse_nonzero_u64
    )]
    pub poll_ms: u64,

    /// Per-collector timeout in milliseconds.
    #[arg(
        long = "timeout",
        default_value_t = DEFAULT_TIMEOUT_MS,
        value_name = "MS",
        value_parser = parse_nonzero_u64
    )]
    pub timeout_ms: u64,

    /// Character budget for rendered `[logs]` output.
    #[arg(
        long = "budget",
        default_value_t = DEFAULT_BUDGET_CHARS,
        value_name = "CHARS",
        value_parser = parse_nonzero_usize
    )]
    pub budget: usize,

    /// Disable character budget truncation, and list repeated log lines one by one.
    #[arg(long = "full")]
    pub full: bool,

    /// Output JSON (`LogBatch` or NDJSON `LogEntry` lines in `--follow`).
    #[arg(long = "json")]
    pub json: bool,

    /// Disable secret value redaction.
    #[arg(long = "no-redact")]
    pub no_redact: bool,

    /// Do not mirror child stdout/stderr to stderr when running `-- <cmd>`.
    #[arg(long = "quiet")]
    pub quiet: bool,

    /// Optional command and arguments to run and follow (pass after `--`).
    #[arg(last = true, allow_hyphen_values = true)]
    pub command: Vec<String>,
}

impl LogsArgs {
    /// Returns the effective character budget (`None` when `--full` is set).
    #[must_use]
    pub fn budget_chars(&self) -> Option<usize> {
        if self.full { None } else { Some(self.budget) }
    }

    /// Converts CLI flags into a [`LogsRequest`].
    #[must_use]
    pub fn to_logs_request(&self) -> LogsRequest {
        LogsRequest {
            target: self.target.clone(),
            cdp_endpoint: self.cdp.clone(),
            allow_remote_cdp: self.allow_remote_cdp,
            pid: self.pid,
            log_paths: self.log_paths.clone(),
            since_last: self.since_last,
            agent_id: self.agent.clone(),
            watch_ms: self.watch_ms,
            budget_chars: self.budget_chars(),
            redact: !self.no_redact,
            timeout_ms: self.timeout_ms,
        }
    }
}

#[derive(Debug, Clone, Args)]
pub struct HistoryArgs {
    /// Maximum number of recent snapshots to display (default: 20).
    #[arg(default_value_t = 20)]
    pub limit: usize,

    /// Output JSON instead of text.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct GcArgs {
    /// Remove snapshots older than this many days.
    #[arg(long = "days", default_value_t = DEFAULT_GC_MAX_AGE_DAYS)]
    pub days: u64,

    /// Maximum total snapshot store size in MiB.
    #[arg(long = "max-mb", default_value_t = DEFAULT_GC_MAX_MB)]
    pub max_mb: u64,

    /// Output JSON instead of text.
    #[arg(long = "json")]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct MetricsArgs {
    /// Target selector: window title substring, `native:pid-<N>`, or executable name.
    pub target: Option<String>,

    /// Explicit native OS process ID.
    #[arg(long = "pid", value_name = "PID", value_parser = parse_nonzero_u32)]
    pub pid: Option<u32>,

    /// Follow mode: continuously sample and report only meaningful changes (not every sample).
    #[arg(long = "follow")]
    pub follow: bool,

    /// Sampling window in milliseconds for snapshot min/max (non-follow mode).
    #[arg(long = "watch", default_value_t = 0, value_name = "MS")]
    pub watch_ms: u64,

    /// Sampling interval in milliseconds (used with `--watch` or `--follow`).
    #[arg(
        long = "interval",
        default_value_t = appsnap_native::DEFAULT_METRICS_INTERVAL_MS,
        value_name = "MS",
        value_parser = parse_nonzero_u64
    )]
    pub interval_ms: u64,

    /// Maximum follow-mode duration in milliseconds (`0` runs until target exits or Ctrl+C).
    #[arg(long = "duration", default_value_t = 0, value_name = "MS")]
    pub duration_ms: u64,

    /// Sliding trend window in milliseconds for leak/spike detection.
    #[arg(
        long = "window",
        default_value_t = 10_000,
        value_name = "MS",
        value_parser = parse_nonzero_u64
    )]
    pub window_ms: u64,

    /// Memory rise threshold percentage within `--window` to emit `memory rising`.
    #[arg(
        long = "mem-pct",
        default_value_t = 30,
        value_name = "PCT",
        value_parser = parse_nonzero_u32
    )]
    pub mem_rise_pct: u32,

    /// CPU percentage threshold above which sustained load emits `cpu pinned`.
    #[arg(
        long = "cpu-pct",
        default_value_t = 90,
        value_name = "PCT",
        value_parser = parse_nonzero_u32
    )]
    pub cpu_pin_pct: u32,

    /// Output JSON (or newline-delimited JSON objects in `--follow` mode).
    #[arg(long = "json")]
    pub json: bool,
}

/// Parses repeated/comma-separated `--sections` values into a [`SectionMask`].
pub fn parse_sections_arg(raw: &[String]) -> Result<SectionMask, String> {
    if raw.is_empty() {
        return Ok(SectionMask::all());
    }
    let joined = raw.join(",");
    SectionMask::from_csv(&joined)
}

/// Parses repeated/comma-separated `--cdp <port>` values into `Vec<u16>`.
pub fn parse_cdp_ports(raw: &[String]) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for entry in raw {
        for tok in entry.split(',') {
            let trimmed = tok.trim();
            if trimmed.is_empty() {
                continue;
            }
            let port: u16 = trimmed
                .parse()
                .map_err(|_| format!("invalid CDP port `{trimmed}` (expected 1..=65535)"))?;
            if port == 0 {
                return Err("CDP port must be between 1 and 65535".to_string());
            }
            if !ports.contains(&port) {
                ports.push(port);
            }
        }
    }
    Ok(ports)
}

fn parse_nonzero_u32(s: &str) -> Result<u32, String> {
    let v: u32 = s
        .parse()
        .map_err(|_| format!("invalid positive integer `{s}`"))?;
    if v == 0 {
        return Err("value must be >= 1".to_string());
    }
    Ok(v)
}

fn parse_nonzero_u64(s: &str) -> Result<u64, String> {
    let v: u64 = s
        .parse()
        .map_err(|_| format!("invalid positive integer `{s}`"))?;
    if v == 0 {
        return Err("value must be >= 1".to_string());
    }
    Ok(v)
}

fn parse_nonzero_usize(s: &str) -> Result<usize, String> {
    let v: usize = s
        .parse()
        .map_err(|_| format!("invalid positive integer `{s}`"))?;
    if v == 0 {
        return Err("value must be >= 1".to_string());
    }
    Ok(v)
}
