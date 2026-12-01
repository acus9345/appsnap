//! Strictly read-only, background-only process-tree metrics collector (`[metrics]`).
//!
//! Samples CPU, resident/working-set memory, OS handle/FD count, thread count,
//! and open TCP/UDP sockets across a target process tree while enforcing the
//! ADR-006 denylist and ADR-008 read-only/background-only constraints.

use std::collections::HashMap;
use std::io::Write;
use std::thread;
use std::time::{Duration, Instant};

use appsnap_core::{
    CollectorError, MetricsAggregator, MetricsFollowConfig, MetricsFollowTracker, MetricsSection,
    ProcessMetricsSample, format_metrics_alert_line, format_sample_summary,
};
use chrono::Utc;

/// Default sampling interval in milliseconds for `--watch` and `--follow`.
pub const DEFAULT_METRICS_INTERVAL_MS: u64 = 500;

/// Abstraction over a process-tree sampler (real OS or deterministic mock).
pub trait ProcessTreeSampler {
    /// Collects one point-in-time [`ProcessMetricsSample`] at `elapsed_ms`.
    fn sample(&mut self, elapsed_ms: u64) -> Result<ProcessMetricsSample, CollectorError>;
}

/// Real OS process-tree sampler tracking CPU deltas across calls.
#[derive(Debug, Clone)]
pub struct OsProcessSampler {
    root_pid: u32,
    extra_pids: Vec<u32>,
    prev_cpu_100ns: HashMap<u32, u64>,
    prev_instant: Option<Instant>,
}

impl OsProcessSampler {
    /// Creates a sampler targeting `root_pid` and its non-denied descendants.
    #[must_use]
    pub fn new(root_pid: u32) -> Self {
        Self {
            root_pid,
            extra_pids: Vec::new(),
            prev_cpu_100ns: HashMap::new(),
            prev_instant: None,
        }
    }

    /// Adds extra non-denied PIDs to aggregate alongside the process tree.
    #[must_use]
    pub fn with_extra_pids(mut self, extra_pids: Vec<u32>) -> Self {
        self.extra_pids = extra_pids;
        self
    }

    /// Returns the target root PID.
    #[must_use]
    pub const fn root_pid(&self) -> u32 {
        self.root_pid
    }
}

impl ProcessTreeSampler for OsProcessSampler {
    fn sample(&mut self, elapsed_ms: u64) -> Result<ProcessMetricsSample, CollectorError> {
        let now = Instant::now();
        let raw = platform::sample_raw_tree(self.root_pid, &self.extra_pids)?;

        let cpu_pct_tenths = if let Some(prev_at) = self.prev_instant {
            let wall_100ns = now.saturating_duration_since(prev_at).as_nanos() / 100;
            let mut delta_100ns: u64 = 0;
            for (&pid, &cur_cpu) in &raw.cpu_100ns_by_pid {
                if let Some(&prev_cpu) = self.prev_cpu_100ns.get(&pid) {
                    delta_100ns = delta_100ns.saturating_add(cur_cpu.saturating_sub(prev_cpu));
                }
            }
            (u128::from(delta_100ns) * 1_000)
                .checked_div(wall_100ns)
                .map(|tenths| tenths.min(u128::from(u32::MAX)) as u32)
        } else {
            None
        };

        self.prev_cpu_100ns = raw.cpu_100ns_by_pid;
        self.prev_instant = Some(now);

        Ok(ProcessMetricsSample {
            timestamp_ms: elapsed_ms,
            process_count: raw.process_count,
            cpu_pct_tenths,
            memory_bytes: raw.memory_bytes,
            handles: raw.handles,
            threads: raw.threads,
            open_sockets: raw.open_sockets,
        })
    }
}

/// Samples a target PID (and its non-denied descendants) over `watch_ms`.
pub fn collect_metrics_for_pid(
    pid: u32,
    extra_pids: &[u32],
    watch_ms: u64,
    interval_ms: u64,
) -> Result<MetricsSection, CollectorError> {
    let mut sampler = OsProcessSampler::new(pid).with_extra_pids(extra_pids.to_vec());
    collect_metrics_window(
        &mut sampler,
        watch_ms,
        interval_ms,
        &MetricsFollowConfig::default(),
    )
}

/// Collects one sample (when `watch_ms == 0`) or a `--watch` window of samples
/// from `sampler`, returning `current`, `min`/`max` over the window, and alerts.
pub fn collect_metrics_window(
    sampler: &mut dyn ProcessTreeSampler,
    watch_ms: u64,
    interval_ms: u64,
    config: &MetricsFollowConfig,
) -> Result<MetricsSection, CollectorError> {
    let mut agg = MetricsAggregator::new(config.clone());
    let start = Instant::now();

    let first = sampler.sample(0)?;
    agg.push(first);

    if watch_ms > 0 {
        let step_ms = compute_watch_step_ms(watch_ms, interval_ms);
        let deadline = start + Duration::from_millis(watch_ms);
        let mut extra_samples = 0usize;
        loop {
            let now = Instant::now();
            if now >= deadline && extra_samples > 0 {
                break;
            }
            let nap = if now >= deadline {
                Duration::from_millis(25)
            } else {
                deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(step_ms))
            };
            thread::sleep(nap);
            let elapsed_ms = start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            match sampler.sample(elapsed_ms) {
                Ok(sample) => {
                    agg.push(sample);
                    extra_samples += 1;
                }
                Err(err @ CollectorError::DeniedTarget { .. }) => return Err(err),
                Err(CollectorError::TargetNotFound(_)) => break,
                Err(_) => break,
            }
        }
    }

    Ok(agg.finish())
}

/// Computes the sampling sleep step for a `--watch` window without capping
/// explicit `--interval` values above 500 ms.
#[must_use]
pub fn compute_watch_step_ms(watch_ms: u64, interval_ms: u64) -> u64 {
    interval_ms.max(25).min((watch_ms / 2).max(25))
}

/// Configuration for follow-mode streaming (`appsnap metrics --follow`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowMetricsOptions {
    pub label: String,
    pub pid: u32,
    pub interval: Duration,
    pub duration: Option<Duration>,
    pub json: bool,
    pub config: MetricsFollowConfig,
}

/// Runs follow mode against `sampler`, printing one baseline header and then
/// ONLY meaningful-change lines (e.g. `"memory rising"`, `"cpu pinned"`).
pub fn follow_metrics_with_sampler<W: Write>(
    sampler: &mut dyn ProcessTreeSampler,
    opts: &FollowMetricsOptions,
    writer: &mut W,
) -> Result<(), CollectorError> {
    let start = Instant::now();
    let baseline = sampler.sample(0)?;
    let mut tracker = MetricsFollowTracker::new(opts.config.clone());
    let initial_alerts = tracker.push(baseline.clone());

    if opts.json {
        let payload = format!(
            "{{\"event\":\"baseline\",\"target\":{},\"pid\":{},\"memory_bytes\":{},\"handles\":{},\"threads\":{},\"open_sockets\":{},\"process_count\":{}}}",
            json_quote(&opts.label),
            opts.pid,
            baseline.memory_bytes,
            opt_u64_json(baseline.handles),
            opt_u64_json(baseline.threads.map(u64::from)),
            baseline.open_sockets,
            baseline.process_count,
        );
        writeln!(writer, "{payload}")?;
    } else {
        writeln!(
            writer,
            "# appsnap metrics --follow | target: \"{}\" | pid: {} | baseline: {}",
            opts.label,
            opts.pid,
            format_sample_summary(&baseline)
        )?;
    }
    emit_follow_alerts(&initial_alerts, &baseline, opts.json, writer)?;
    writer.flush()?;

    let interval = opts.interval.max(Duration::from_millis(10));
    let deadline = opts.duration.map(|d| start + d);

    loop {
        if let Some(end) = deadline {
            let now = Instant::now();
            if now >= end {
                break;
            }
            let remaining = end.saturating_duration_since(now);
            thread::sleep(remaining.min(interval));
        } else {
            thread::sleep(interval);
        }

        let elapsed_ms = start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        match sampler.sample(elapsed_ms) {
            Ok(sample) => {
                let alerts = tracker.push(sample.clone());
                if !alerts.is_empty() {
                    emit_follow_alerts(&alerts, &sample, opts.json, writer)?;
                    writer.flush()?;
                }
            }
            Err(err @ CollectorError::DeniedTarget { .. }) => return Err(err),
            Err(CollectorError::TargetNotFound(_)) => {
                if opts.json {
                    writeln!(writer, "{{\"event\":\"exited\",\"pid\":{}}}", opts.pid)?;
                } else {
                    writeln!(writer, "# target exited (pid {})", opts.pid)?;
                }
                writer.flush()?;
                break;
            }
            Err(err) => return Err(err),
        }
    }

    Ok(())
}

/// Runs follow mode against a live OS process tree.
pub fn follow_metrics_for_pid<W: Write>(
    opts: &FollowMetricsOptions,
    writer: &mut W,
) -> Result<(), CollectorError> {
    let mut sampler = OsProcessSampler::new(opts.pid);
    follow_metrics_with_sampler(&mut sampler, opts, writer)
}

fn emit_follow_alerts<W: Write>(
    alerts: &[appsnap_core::MetricsAlert],
    sample: &ProcessMetricsSample,
    json: bool,
    writer: &mut W,
) -> Result<(), CollectorError> {
    for alert in alerts {
        if json {
            let line = format!(
                "{{\"event\":\"alert\",\"kind\":{},\"timestamp_ms\":{},\"message\":{},\"memory_bytes\":{},\"cpu_pct_tenths\":{},\"handles\":{},\"threads\":{},\"open_sockets\":{}}}",
                json_quote(alert.kind.label()),
                alert.timestamp_ms,
                json_quote(&alert.message),
                sample.memory_bytes,
                opt_u64_json(sample.cpu_pct_tenths.map(u64::from)),
                opt_u64_json(sample.handles),
                opt_u64_json(sample.threads.map(u64::from)),
                sample.open_sockets,
            );
            writeln!(writer, "{line}")?;
        } else {
            let wall = Utc::now().format("%H:%M:%S%.3f").to_string();
            writeln!(writer, "{}", format_metrics_alert_line(&wall, alert))?;
        }
    }
    Ok(())
}

fn opt_u64_json(val: Option<u64>) -> String {
    val.map_or_else(|| "null".to_string(), |v| v.to_string())
}

fn json_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg_attr(not(any(windows, target_os = "linux")), allow(dead_code))]
struct RawTreeSample {
    process_count: u32,
    memory_bytes: u64,
    handles: Option<u64>,
    threads: Option<u32>,
    open_sockets: u32,
    cpu_100ns_by_pid: HashMap<u32, u64>,
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::mem::size_of;

    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::{
        GetProcessHandleCount, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use crate::network::collect_sockets_for_pids;
    use crate::process::{partition_pids_by_denylist, snapshot_process_tree_members};

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is an exclusively owned Win32 process handle.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub(super) fn sample_raw_tree(
        root_pid: u32,
        extra_pids: &[u32],
    ) -> Result<RawTreeSample, CollectorError> {
        let mut members = snapshot_process_tree_members(root_pid)?;
        if !extra_pids.is_empty() {
            let (allowed_extra, _) = partition_pids_by_denylist(extra_pids);
            for extra in allowed_extra {
                if !members.iter().any(|&(p, _)| p == extra) {
                    members.push((extra, 0));
                }
            }
        }

        let mut memory_bytes: u64 = 0;
        let mut handles_total: u64 = 0;
        let mut any_handles = false;
        let mut threads_total: u32 = 0;
        let mut cpu_100ns_by_pid = HashMap::with_capacity(members.len());
        let mut pids = Vec::with_capacity(members.len());

        for (pid, threads) in members {
            pids.push(pid);
            threads_total = threads_total.saturating_add(threads);
            if let Some((mem, hcount, cpu)) = query_pid_stats(pid) {
                memory_bytes = memory_bytes.saturating_add(mem);
                if let Some(h) = hcount {
                    handles_total = handles_total.saturating_add(u64::from(h));
                    any_handles = true;
                }
                if let Some(c) = cpu {
                    cpu_100ns_by_pid.insert(pid, c);
                }
            }
        }

        let open_sockets = collect_sockets_for_pids(&pids).map_or(0, |s| s.len() as u32);

        Ok(RawTreeSample {
            process_count: pids.len() as u32,
            memory_bytes,
            handles: any_handles.then_some(handles_total),
            threads: Some(threads_total),
            open_sockets,
            cpu_100ns_by_pid,
        })
    }

    fn query_pid_stats(pid: u32) -> Option<(u64, Option<u32>, Option<u64>)> {
        // SAFETY: Strictly read-only limited query handle (ADR-008).
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let _guard = OwnedHandle(handle);

        let mut mem_counters = PROCESS_MEMORY_COUNTERS {
            cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        // SAFETY: `mem_counters.cb` matches `size_of::<PROCESS_MEMORY_COUNTERS>()`.
        let mem = unsafe { GetProcessMemoryInfo(handle, &mut mem_counters, mem_counters.cb) }
            .ok()
            .map_or(0, |()| mem_counters.WorkingSetSize as u64);

        let mut handle_count: u32 = 0;
        // SAFETY: Valid process handle and mutable u32 pointer.
        let handles = unsafe { GetProcessHandleCount(handle, &mut handle_count) }
            .ok()
            .map(|()| handle_count);

        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: Valid process handle and initialized `FILETIME` out-params.
        let cpu_100ns =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }
                .ok()
                .map(|()| filetime_to_u64(kernel).saturating_add(filetime_to_u64(user)));

        Some((mem, handles, cpu_100ns))
    }

    const fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::collections::{HashSet, VecDeque};
    use std::fs;
    use std::path::Path;

    use appsnap_core::denylist::{check_process, is_denied_process_name};

    use crate::process::is_denied_process_entry;

    const TICKS_PER_SEC: u64 = 100;

    struct LinuxProcStat {
        pid: u32,
        ppid: u32,
        name: String,
        cpu_ticks: u64,
        threads: u32,
    }

    pub(super) fn sample_raw_tree(
        root_pid: u32,
        extra_pids: &[u32],
    ) -> Result<RawTreeSample, CollectorError> {
        let mut by_pid: HashMap<u32, LinuxProcStat> = HashMap::new();
        let mut children_by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();

        let entries = fs::read_dir("/proc")?;
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(pid) = fname.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if let Some(stat) = read_proc_stat(pid) {
                if stat.ppid > 0 && stat.ppid != stat.pid {
                    children_by_ppid.entry(stat.ppid).or_default().push(pid);
                }
                by_pid.insert(pid, stat);
            }
        }

        let Some(root_stat) = by_pid.get(&root_pid) else {
            return Err(CollectorError::TargetNotFound(format!(
                "process pid {root_pid} not found"
            )));
        };

        check_process(Some(&root_stat.name), None)?;
        let root_exe = read_exe_lossy(root_pid);
        let root_cmd = read_cmdline_lossy(root_pid);
        if is_denied_process_entry(&root_stat.name, root_exe.as_deref(), root_cmd.as_deref()) {
            return Err(CollectorError::DeniedTarget {
                target: root_stat.name.clone(),
                reason: "protected by ADR-006 proxy denylist".to_string(),
            });
        }

        let mut tree_pids = Vec::new();
        let mut visited = HashSet::new();
        let mut queue = VecDeque::new();
        visited.insert(root_pid);
        queue.push_back(root_pid);
        tree_pids.push(root_pid);

        while let Some(cur) = queue.pop_front() {
            if let Some(kids) = children_by_ppid.get(&cur) {
                for &child in kids {
                    if !visited.insert(child) {
                        continue;
                    }
                    if is_pid_denied(child, by_pid.get(&child).map(|s| s.name.as_str())) {
                        continue;
                    }
                    tree_pids.push(child);
                    queue.push_back(child);
                }
            }
        }

        for &extra in extra_pids {
            if visited.insert(extra)
                && !is_pid_denied(extra, by_pid.get(&extra).map(|s| s.name.as_str()))
            {
                tree_pids.push(extra);
            }
        }

        let mut memory_bytes: u64 = 0;
        let mut handles_total: u64 = 0;
        let mut any_handles = false;
        let mut threads_total: u32 = 0;
        let mut open_sockets: u32 = 0;
        let mut cpu_100ns_by_pid = HashMap::with_capacity(tree_pids.len());

        for &pid in &tree_pids {
            if let Some(stat) = by_pid.get(&pid) {
                threads_total = threads_total.saturating_add(stat.threads);
                let cpu_100ns = stat
                    .cpu_ticks
                    .saturating_mul(10_000_000 / TICKS_PER_SEC.max(1));
                cpu_100ns_by_pid.insert(pid, cpu_100ns);
            }
            memory_bytes = memory_bytes.saturating_add(read_vm_rss_bytes(pid));
            if let Some((fd_count, sock_count)) = read_fd_and_socket_counts(pid) {
                handles_total = handles_total.saturating_add(fd_count);
                open_sockets = open_sockets.saturating_add(sock_count);
                any_handles = true;
            }
        }

        Ok(RawTreeSample {
            process_count: tree_pids.len() as u32,
            memory_bytes,
            handles: any_handles.then_some(handles_total),
            threads: Some(threads_total),
            open_sockets,
            cpu_100ns_by_pid,
        })
    }

    fn is_pid_denied(pid: u32, name: Option<&str>) -> bool {
        if let Some(n) = name
            && is_denied_process_name(n)
        {
            return true;
        }
        let exe = read_exe_lossy(pid);
        let cmd = read_cmdline_lossy(pid);
        is_denied_process_entry(name.unwrap_or(""), exe.as_deref(), cmd.as_deref())
    }

    fn read_exe_lossy(pid: u32) -> Option<String> {
        fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    fn read_cmdline_lossy(pid: u32) -> Option<String> {
        let bytes = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
        if bytes.is_empty() {
            return None;
        }
        let joined: String = bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s))
            .collect::<Vec<_>>()
            .join(" ");
        (!joined.is_empty()).then_some(joined)
    }

    fn read_proc_stat(pid: u32) -> Option<LinuxProcStat> {
        let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let open_paren = raw.find('(')?;
        let close_paren = raw.rfind(')')?;
        if close_paren <= open_paren {
            return None;
        }
        let name = raw[open_paren + 1..close_paren].to_string();
        let after = raw[close_paren + 1..].trim_start();
        let fields: Vec<&str> = after.split_whitespace().collect();
        // Field 0 is state (field 3 in /proc/pid/stat), so ppid is index 1,
        // utime is index 11, stime is index 12, num_threads is index 17.
        if fields.len() <= 17 {
            return None;
        }
        let ppid = fields[1].parse::<u32>().ok()?;
        let utime = fields[11].parse::<u64>().ok()?;
        let stime = fields[12].parse::<u64>().ok()?;
        let threads = fields[17].parse::<u32>().unwrap_or(1);
        Some(LinuxProcStat {
            pid,
            ppid,
            name,
            cpu_ticks: utime.saturating_add(stime),
            threads,
        })
    }

    fn read_vm_rss_bytes(pid: u32) -> u64 {
        let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) else {
            return 0;
        };
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
                return kb.saturating_mul(1024);
            }
        }
        0
    }

    fn read_fd_and_socket_counts(pid: u32) -> Option<(u64, u32)> {
        let dir = Path::new("/proc").join(pid.to_string()).join("fd");
        let entries = fs::read_dir(dir).ok()?;
        let mut fds = 0u64;
        let mut sockets = 0u32;
        for entry in entries.flatten() {
            fds = fds.saturating_add(1);
            if let Ok(target) = fs::read_link(entry.path()) {
                let s = target.to_string_lossy();
                if s.starts_with("socket:[") {
                    sockets = sockets.saturating_add(1);
                }
            }
        }
        Some((fds, sockets))
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod platform {
    use super::*;

    pub(super) fn sample_raw_tree(
        _root_pid: u32,
        _extra_pids: &[u32],
    ) -> Result<RawTreeSample, CollectorError> {
        Err(CollectorError::Unsupported(
            "native process metrics are only supported on Windows and Linux".to_string(),
        ))
    }
}
