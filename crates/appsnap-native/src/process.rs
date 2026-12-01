//! Read-only Windows process, window, child-tree, and `--remote-debugging-port`
//! discovery and target resolution.
//!
//! Strictly enforces ADR-006 denylist checks on every discovered or queried
//! process/window and never activates, focuses, or modifies any window (ADR-008).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use appsnap_core::denylist::{
    check_process, filter_targets, is_denied_path, is_denied_process_name, is_denied_text,
};
use appsnap_core::{CollectorError, TargetDescriptor, TargetKind, TargetMeta};

/// Metadata describing a visible top-level desktop window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowInfo {
    pub hwnd: isize,
    pub pid: u32,
    pub title: String,
    pub class_name: String,
    pub visible: bool,
    /// `(left, top, width, height)` in screen pixels.
    pub rect: (i32, i32, i32, i32),
}

/// Read-only metadata for a running OS process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe_path: Option<String>,
    pub command_line: Option<String>,
    pub memory_bytes: Option<u64>,
    pub cdp_port: Option<u16>,
    pub child_pids: Vec<u32>,
}

/// Query selector for resolving a native target process/window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeTargetQuery {
    /// Exact OS process ID.
    ByPid(u32),
    /// Case-insensitive substring match against visible window titles.
    ByTitle(String),
    /// Case-insensitive match against executable filename or stem.
    ByExe(String),
    /// Smart resolution: numeric PID if all ASCII digits, else title substring,
    /// falling back to executable name.
    Auto(String),
}

/// Fully resolved native target with process metadata, optional primary window,
/// and optional auto-detected loopback CDP endpoint for hybrid `cdp+native`
/// routing in the CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNativeTarget {
    pub pid: u32,
    pub hwnd: Option<isize>,
    pub title: Option<String>,
    pub window_rect: Option<(i32, i32, i32, i32)>,
    pub process: ProcessInfo,
    pub cdp_endpoint: Option<String>,
}

impl ResolvedNativeTarget {
    /// Returns all non-denied PIDs in this target's process tree (root + children).
    #[must_use]
    pub fn pid_tree(&self) -> Vec<u32> {
        let mut pids = Vec::with_capacity(1 + self.process.child_pids.len());
        pids.push(self.pid);
        for &child in &self.process.child_pids {
            if !pids.contains(&child) {
                pids.push(child);
            }
        }
        pids
    }

    /// Converts this resolved target into `appsnap_core::TargetMeta`.
    #[must_use]
    pub fn to_target_meta(&self) -> TargetMeta {
        let label = self
            .title
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| self.process.name.clone());

        let viewport = self.window_rect.and_then(|(_, _, w, h)| {
            if w > 0 && h > 0 {
                Some((w as u32, h as u32))
            } else {
                None
            }
        });

        let mut extra = BTreeMap::new();
        if !self.process.child_pids.is_empty() {
            extra.insert(
                "children".to_string(),
                self.process.child_pids.len().to_string(),
            );
        }
        if let Some(port) = self.process.cdp_port {
            extra.insert("cdp_port".to_string(), port.to_string());
        }

        TargetMeta {
            label,
            kind: if self.cdp_endpoint.is_some() {
                TargetKind::Hybrid
            } else {
                TargetKind::Native
            },
            pid: Some(self.pid),
            exe: self
                .process
                .exe_path
                .clone()
                .or_else(|| Some(self.process.name.clone())),
            url: None,
            title: self.title.clone(),
            viewport,
            focus_ref: None,
            memory_bytes: self.process.memory_bytes,
            extra,
        }
    }

    /// Converts this resolved target into a `TargetDescriptor`.
    #[must_use]
    pub fn to_descriptor(&self) -> TargetDescriptor {
        let title = self
            .title
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| self.process.name.clone());
        let mut detail = self.process.name.clone();
        if let Some(ep) = &self.cdp_endpoint {
            detail.push_str(&format!(" [cdp: {ep}]"));
        }
        TargetDescriptor {
            id: format!("native:pid-{}", self.pid),
            kind: if self.cdp_endpoint.is_some() {
                TargetKind::Hybrid
            } else {
                TargetKind::Native
            },
            title,
            detail,
            pid: Some(self.pid),
            cdp_endpoint: self.cdp_endpoint.clone(),
        }
    }
}

/// Extracts an explicit `--remote-debugging-port` value (`1..=65535`) from a
/// process command line.
///
/// Supports `--remote-debugging-port=9222`, `--remote-debugging-port 9222`, and
/// quoted variants. Port `0` (ephemeral/disabled) and out-of-range values return
/// `None`.
#[must_use]
pub fn extract_remote_debugging_port(cmd_line: &str) -> Option<u16> {
    let tokens = tokenize_cmdline(cmd_line);
    let mut iter = tokens.iter().peekable();
    while let Some(tok) = iter.next() {
        let lower = tok.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("--remote-debugging-port=") {
            if let Some(port) = parse_valid_port(rest) {
                return Some(port);
            }
        } else if lower == "--remote-debugging-port"
            && let Some(next_tok) = iter.next()
            && let Some(port) = parse_valid_port(next_tok)
        {
            return Some(port);
        }
    }
    None
}

/// Extracts a loopback CDP HTTP base URL (`http://127.0.0.1:<port>`) when a
/// process command line specifies `--remote-debugging-port`.
#[must_use]
pub fn cdp_endpoint_from_cmdline(cmd_line: &str) -> Option<String> {
    let port = extract_remote_debugging_port(cmd_line)?;
    Some(format!("http://127.0.0.1:{port}"))
}

fn parse_valid_port(raw: &str) -> Option<u16> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    let port: u16 = trimmed.parse().ok()?;
    if port == 0 { None } else { Some(port) }
}

fn tokenize_cmdline(cmd_line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quote: Option<char> = None;

    for ch in cmd_line.chars() {
        match in_quote {
            Some(q) if ch == q => {
                in_quote = None;
            }
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => {
                in_quote = Some(ch);
            }
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Checks a `ProcessInfo` against the hard-coded ADR-006 denylist.
pub fn check_process_info(info: &ProcessInfo) -> Result<(), CollectorError> {
    check_process(Some(&info.name), info.exe_path.as_deref())?;
    if let Some(cmd) = info.command_line.as_deref()
        && is_denied_text(cmd)
    {
        return Err(CollectorError::DeniedTarget {
            target: info.name.clone(),
            reason: "command line references ADR-006 protected proxy".to_string(),
        });
    }
    Ok(())
}

/// Returns `true` if the given process metadata matches the ADR-006 denylist.
#[must_use]
pub fn is_denied_process_entry(name: &str, exe_path: Option<&str>, cmd_line: Option<&str>) -> bool {
    is_denied_process_name(name)
        || is_denied_path(name)
        || exe_path.is_some_and(is_denied_path)
        || cmd_line.is_some_and(is_denied_text)
}

/// Discovers visible native desktop window targets, automatically excluding
/// ADR-006 protected processes and annotating processes that expose
/// `--remote-debugging-port` as `TargetKind::Hybrid`.
pub fn discover_native_targets() -> Result<Vec<TargetDescriptor>, CollectorError> {
    let windows = list_top_level_windows()?;
    let snap = snapshot_processes()?;
    let mut descriptors = Vec::new();
    let mut seen_window_keys: HashSet<(u32, String)> = HashSet::new();

    for win in windows {
        let proc_row = snap.by_pid.get(&win.pid);
        let name = proc_row
            .map(|r| r.name.clone())
            .unwrap_or_else(|| format!("pid-{}", win.pid));
        let exe_path = query_exe_path(win.pid);
        let cmd_line = query_command_line(win.pid);

        if is_denied_process_entry(&name, exe_path.as_deref(), cmd_line.as_deref())
            || is_denied_text(&win.title)
        {
            continue;
        }

        // Also check parent process for Chromium/Electron apps where the
        // debugging flag sits on the main browser process or the current proc.
        let cdp_endpoint = cmd_line
            .as_deref()
            .and_then(cdp_endpoint_from_cmdline)
            .or_else(|| {
                proc_row
                    .and_then(|r| r.parent_pid)
                    .and_then(query_command_line)
                    .and_then(|c| cdp_endpoint_from_cmdline(&c))
            });

        if !seen_window_keys.insert((win.pid, win.title.clone())) {
            continue;
        }

        let mut detail = name;
        if let Some(ep) = &cdp_endpoint {
            detail.push_str(&format!(" [cdp: {ep}]"));
        }

        descriptors.push(TargetDescriptor {
            id: format!("native:pid-{}-hwnd-{:#x}", win.pid, win.hwnd as usize),
            kind: if cdp_endpoint.is_some() {
                TargetKind::Hybrid
            } else {
                TargetKind::Native
            },
            title: win.title,
            detail,
            pid: Some(win.pid),
            cdp_endpoint,
        });
    }

    Ok(filter_targets(descriptors))
}

/// Resolves a target query string using `NativeTargetQuery::Auto`.
pub fn resolve_target_str(query: &str) -> Result<ResolvedNativeTarget, CollectorError> {
    resolve_native_target(&NativeTargetQuery::Auto(query.to_string()))
}

/// Resolves a target strictly by PID.
pub fn resolve_target_pid(pid: u32) -> Result<ResolvedNativeTarget, CollectorError> {
    resolve_native_target(&NativeTargetQuery::ByPid(pid))
}

/// Resolves a native target by PID, window title substring, or executable name.
///
/// Refuses any ADR-006 protected target with `CollectorError::DeniedTarget`.
pub fn resolve_native_target(
    query: &NativeTargetQuery,
) -> Result<ResolvedNativeTarget, CollectorError> {
    match query {
        NativeTargetQuery::ByPid(pid) => resolve_by_pid(*pid),
        NativeTargetQuery::ByTitle(substr) => {
            check_query_text(substr)?;
            resolve_by_title(substr)
        }
        NativeTargetQuery::ByExe(exe) => {
            check_query_text(exe)?;
            resolve_by_exe(exe)
        }
        NativeTargetQuery::Auto(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(CollectorError::TargetNotFound(
                    "empty target selector".to_string(),
                ));
            }
            check_query_text(trimmed)?;
            if trimmed.chars().all(|c| c.is_ascii_digit())
                && let Ok(pid) = trimmed.parse::<u32>()
            {
                return resolve_by_pid(pid);
            }
            match resolve_by_title(trimmed) {
                Ok(found) => Ok(found),
                Err(err @ CollectorError::DeniedTarget { .. }) => Err(err),
                Err(CollectorError::TargetNotFound(_)) => resolve_by_exe(trimmed),
                Err(other) => Err(other),
            }
        }
    }
}

fn check_query_text(query: &str) -> Result<(), CollectorError> {
    if is_denied_text(query) || is_denied_process_name(query) || is_denied_path(query) {
        return Err(CollectorError::DeniedTarget {
            target: query.to_string(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        });
    }
    Ok(())
}

fn resolve_by_pid(pid: u32) -> Result<ResolvedNativeTarget, CollectorError> {
    let process = inspect_process(pid)?;
    let window = find_primary_window_for_pid_tree(pid, &process.child_pids);
    if let Some(ref w) = window
        && is_denied_text(&w.title)
    {
        return Err(CollectorError::DeniedTarget {
            target: w.title.clone(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        });
    }
    let cdp_endpoint = detect_cdp_endpoint(&process);
    Ok(ResolvedNativeTarget {
        pid,
        hwnd: window.as_ref().map(|w| w.hwnd),
        title: window.as_ref().map(|w| w.title.clone()),
        window_rect: window.as_ref().map(|w| w.rect),
        process,
        cdp_endpoint,
    })
}

fn resolve_by_title(substr: &str) -> Result<ResolvedNativeTarget, CollectorError> {
    let needle = substr.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Err(CollectorError::TargetNotFound(
            "empty window title query".to_string(),
        ));
    }
    let windows = list_top_level_windows()?;
    // Prefer exact case-insensitive title match, then substring match.
    let mut matched: Option<WindowInfo> = None;
    for win in windows {
        let lower_title = win.title.to_ascii_lowercase();
        if lower_title == needle {
            matched = Some(win);
            break;
        }
        if matched.is_none() && lower_title.contains(&needle) {
            matched = Some(win);
        }
    }

    let Some(win) = matched else {
        return Err(CollectorError::TargetNotFound(format!(
            "no visible window matching title `{substr}`"
        )));
    };

    if is_denied_text(&win.title) {
        return Err(CollectorError::DeniedTarget {
            target: win.title,
            reason: "protected by ADR-006 proxy denylist".to_string(),
        });
    }

    let process = inspect_process(win.pid)?;
    let cdp_endpoint = detect_cdp_endpoint(&process);
    Ok(ResolvedNativeTarget {
        pid: win.pid,
        hwnd: Some(win.hwnd),
        title: Some(win.title),
        window_rect: Some(win.rect),
        process,
        cdp_endpoint,
    })
}

fn resolve_by_exe(exe_query: &str) -> Result<ResolvedNativeTarget, CollectorError> {
    let needle = exe_query.trim().to_ascii_lowercase();
    let needle_stem = needle.strip_suffix(".exe").unwrap_or(&needle);
    if needle_stem.is_empty() {
        return Err(CollectorError::TargetNotFound(
            "empty executable query".to_string(),
        ));
    }

    let snap = snapshot_processes()?;
    let windows = list_top_level_windows().unwrap_or_default();
    let window_by_pid: HashMap<u32, WindowInfo> =
        windows.into_iter().fold(HashMap::new(), |mut acc, w| {
            acc.entry(w.pid).or_insert(w);
            acc
        });

    let mut candidates: Vec<&ProcSnapshotRow> = snap
        .by_pid
        .values()
        .filter(|row| {
            if is_denied_process_name(&row.name) || is_denied_path(&row.name) {
                return false;
            }
            let lower = row.name.to_ascii_lowercase();
            let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
            lower == needle || stem == needle_stem || stem.contains(needle_stem)
        })
        .collect();

    if candidates.is_empty() {
        return Err(CollectorError::TargetNotFound(format!(
            "no process matching `{exe_query}`"
        )));
    }

    // Prefer exact stem match, then processes with a visible window, then lowest PID.
    candidates.sort_by_key(|row| {
        let lower = row.name.to_ascii_lowercase();
        let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
        let exact = usize::from(stem != needle_stem && lower != needle);
        let has_win = usize::from(!window_by_pid.contains_key(&row.pid));
        (exact, has_win, row.pid)
    });

    let chosen = candidates[0];
    let process = inspect_process(chosen.pid)?;
    let window = window_by_pid
        .get(&chosen.pid)
        .cloned()
        .or_else(|| find_primary_window_for_pid_tree(chosen.pid, &process.child_pids));
    let cdp_endpoint = detect_cdp_endpoint(&process);

    Ok(ResolvedNativeTarget {
        pid: chosen.pid,
        hwnd: window.as_ref().map(|w| w.hwnd),
        title: window.as_ref().map(|w| w.title.clone()),
        window_rect: window.as_ref().map(|w| w.rect),
        process,
        cdp_endpoint,
    })
}

fn detect_cdp_endpoint(process: &ProcessInfo) -> Option<String> {
    if let Some(port) = process.cdp_port {
        return Some(format!("http://127.0.0.1:{port}"));
    }
    if let Some(parent_pid) = process.parent_pid
        && let Some(cmd) = query_command_line(parent_pid)
        && let Some(ep) = cdp_endpoint_from_cmdline(&cmd)
    {
        return Some(ep);
    }
    for &child_pid in &process.child_pids {
        if let Some(cmd) = query_command_line(child_pid)
            && let Some(ep) = cdp_endpoint_from_cmdline(&cmd)
        {
            return Some(ep);
        }
    }
    None
}

/// Inspects a single process by PID, returning executable path, memory usage,
/// command line, detected `--remote-debugging-port`, and non-denied descendant
/// child PIDs.
///
/// Returns `CollectorError::DeniedTarget` if the process matches ADR-006.
pub fn inspect_process(pid: u32) -> Result<ProcessInfo, CollectorError> {
    let snap = snapshot_processes()?;
    let Some(row) = snap.by_pid.get(&pid) else {
        return Err(CollectorError::TargetNotFound(format!(
            "process pid {pid} not found"
        )));
    };

    // Enforce ADR-006 on process name before issuing any `OpenProcess` calls.
    check_process(Some(&row.name), None)?;

    let exe_path = query_exe_path(pid);
    let command_line = query_command_line(pid);
    let cdp_port = command_line
        .as_deref()
        .and_then(extract_remote_debugging_port);
    let memory_bytes = query_memory_bytes(pid);

    let mut child_pids = collect_non_denied_descendants(&snap, pid);
    child_pids.sort_unstable();

    let info = ProcessInfo {
        pid,
        parent_pid: row.parent_pid,
        name: row.name.clone(),
        exe_path,
        command_line,
        memory_bytes,
        cdp_port,
        child_pids,
    };

    check_process_info(&info)?;
    Ok(info)
}

/// Returns `(pid, thread_count)` pairs for `root_pid` and all non-denied
/// descendant processes, enforcing ADR-006 on the root before returning.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn snapshot_process_tree_members(
    root_pid: u32,
) -> Result<Vec<(u32, u32)>, CollectorError> {
    let snap = snapshot_processes()?;
    let Some(row) = snap.by_pid.get(&root_pid) else {
        return Err(CollectorError::TargetNotFound(format!(
            "process pid {root_pid} not found"
        )));
    };

    check_process(Some(&row.name), None)?;
    let exe_path = query_exe_path(root_pid);
    let command_line = query_command_line(root_pid);
    if is_denied_process_entry(&row.name, exe_path.as_deref(), command_line.as_deref()) {
        return Err(CollectorError::DeniedTarget {
            target: row.name.clone(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        });
    }

    let children = collect_non_denied_descendants(&snap, root_pid);
    let mut members = Vec::with_capacity(1 + children.len());
    members.push((root_pid, row.threads));
    for child in children {
        if let Some(child_row) = snap.by_pid.get(&child) {
            members.push((child, child_row.threads));
        }
    }
    Ok(members)
}

fn collect_non_denied_descendants(snap: &ProcSnapshot, root_pid: u32) -> Vec<u32> {
    let mut child_pids = Vec::new();
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    visited.insert(root_pid);
    queue.push_back(root_pid);

    while let Some(cur) = queue.pop_front() {
        if let Some(children) = snap.children_by_ppid.get(&cur) {
            for &child in children {
                if !visited.insert(child) {
                    continue;
                }
                if let Some(child_row) = snap.by_pid.get(&child) {
                    if is_denied_process_name(&child_row.name) || is_denied_path(&child_row.name) {
                        continue;
                    }
                    let child_exe = query_exe_path(child);
                    if is_denied_process_entry(&child_row.name, child_exe.as_deref(), None) {
                        continue;
                    }
                }
                child_pids.push(child);
                queue.push_back(child);
            }
        }
    }
    child_pids
}

/// Returns the set of PIDs currently running on the host that match ADR-006's
/// denylist (used to exclude protected processes from socket and window scans).
#[must_use]
pub fn denied_process_pids() -> HashSet<u32> {
    let Ok(snap) = snapshot_processes() else {
        return HashSet::new();
    };
    let mut denied = HashSet::new();
    for (&pid, row) in &snap.by_pid {
        if is_denied_process_name(&row.name) || is_denied_path(&row.name) {
            denied.insert(pid);
            continue;
        }
        if let Some(exe) = query_exe_path(pid)
            && is_denied_path(&exe)
        {
            denied.insert(pid);
        }
    }
    denied
}

/// Partition `target_pids` into `(allowed, denied)` sets under ADR-006 without
/// opening handles to unrelated processes on the host.
#[must_use]
pub(crate) fn partition_pids_by_denylist(target_pids: &[u32]) -> (HashSet<u32>, HashSet<u32>) {
    let snap = snapshot_processes().ok();
    let mut allowed = HashSet::with_capacity(target_pids.len());
    let mut denied = HashSet::new();
    for &pid in target_pids {
        let row_name = snap
            .as_ref()
            .and_then(|s| s.by_pid.get(&pid))
            .map(|r| r.name.as_str());
        let name_denied = row_name.is_some_and(|n| is_denied_process_name(n) || is_denied_path(n));
        let exe_denied =
            !name_denied && query_exe_path(pid).is_some_and(|exe| is_denied_path(&exe));
        if name_denied || exe_denied {
            denied.insert(pid);
        } else {
            allowed.insert(pid);
        }
    }
    (allowed, denied)
}

/// Finds the primary visible top-level window belonging to `pid` (if any),
/// excluding ADR-006 protected processes.
#[must_use]
pub fn find_primary_window_for_pid(pid: u32) -> Option<WindowInfo> {
    find_primary_window_for_pid_tree(pid, &[])
}

fn find_primary_window_for_pid_tree(pid: u32, child_pids: &[u32]) -> Option<WindowInfo> {
    let windows = list_top_level_windows().ok()?;
    if let Some(direct) = windows.iter().find(|w| w.pid == pid) {
        return Some(direct.clone());
    }
    windows.into_iter().find(|w| child_pids.contains(&w.pid))
}

/// Lists visible, titled top-level windows, excluding ADR-006 denied processes.
pub fn list_top_level_windows() -> Result<Vec<WindowInfo>, CollectorError> {
    let raw = list_top_level_windows_raw()?;
    let denied = denied_process_pids();
    Ok(raw
        .into_iter()
        .filter(|w| !denied.contains(&w.pid) && !is_denied_text(&w.title))
        .collect())
}

/// Maximum UTF-16 code units allocated when querying a window title via
/// `GetWindowTextW` (guards against adversarial/buggy huge lengths).
pub const MAX_WINDOW_TITLE_CHARS: usize = 4096;

/// Clamps a raw Win32 `GetWindowTextLengthW` return value to `0..=max_chars`.
#[must_use]
pub fn clamp_window_text_len(raw_len: i32, max_chars: usize) -> usize {
    if raw_len <= 0 {
        0
    } else {
        (raw_len as usize).min(max_chars)
    }
}

/// Returns `true` when a `GetLastError()` code observed after `EnumWindows`
/// returns `FALSE` indicates a non-interactive / headless window station or
/// missing desktop rather than an actionable fault.
#[must_use]
pub const fn is_headless_enum_windows_error(win32_error: u32) -> bool {
    // 0 = NO_ERROR, 5 = ERROR_ACCESS_DENIED, 87 = ERROR_INVALID_PARAMETER,
    // 1400 = ERROR_INVALID_WINDOW_HANDLE
    matches!(win32_error, 0 | 5 | 87 | 1400)
}

#[derive(Debug, Clone)]
struct ProcSnapshotRow {
    pid: u32,
    parent_pid: Option<u32>,
    name: String,
    threads: u32,
}

#[derive(Debug, Default)]
struct ProcSnapshot {
    by_pid: HashMap<u32, ProcSnapshotRow>,
    children_by_ppid: HashMap<u32, Vec<u32>>,
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, HANDLE, HWND, LPARAM, NO_ERROR, RECT, SetLastError,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::{
        OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GWL_EXSTYLE, GetClassNameW, GetWindowLongW, GetWindowRect,
        GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible,
        WS_EX_TOOLWINDOW,
    };
    use windows::core::{BOOL, PWSTR};

    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    const MAX_CMDLINE_BUFFER_BYTES: usize = 64 * 1024;

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtQueryInformationProcess(
            process_handle: HANDLE,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is a valid Win32 handle owned exclusively by this guard.
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    pub(super) fn snapshot_processes() -> Result<ProcSnapshot, CollectorError> {
        // SAFETY: `CreateToolhelp32Snapshot` with `TH32CS_SNAPPROCESS` takes no pointers.
        let handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|e| CollectorError::Other(format!("CreateToolhelp32Snapshot failed: {e}")))?;
        let _guard = OwnedHandle(handle);

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut snap = ProcSnapshot::default();
        // SAFETY: `entry.dwSize` is initialized and `handle` is a valid snapshot handle.
        if unsafe { Process32FirstW(handle, &mut entry) }.is_ok() {
            loop {
                let name = utf16_nul_to_string(&entry.szExeFile);
                let pid = entry.th32ProcessID;
                let ppid = if entry.th32ParentProcessID == 0 || entry.th32ParentProcessID == pid {
                    None
                } else {
                    Some(entry.th32ParentProcessID)
                };
                if let Some(p) = ppid {
                    snap.children_by_ppid.entry(p).or_default().push(pid);
                }
                snap.by_pid.insert(
                    pid,
                    ProcSnapshotRow {
                        pid,
                        parent_pid: ppid,
                        name,
                        threads: entry.cntThreads,
                    },
                );
                // SAFETY: `entry.dwSize` remains valid across iterations.
                if unsafe { Process32NextW(handle, &mut entry) }.is_err() {
                    break;
                }
            }
        }

        Ok(snap)
    }

    pub(super) fn query_exe_path(pid: u32) -> Option<String> {
        // SAFETY: Read-only limited query handle.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let _guard = OwnedHandle(handle);

        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` has capacity `len` UTF-16 code units.
        unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
        }
        .ok()?;
        buf.truncate(len as usize);
        Some(String::from_utf16_lossy(&buf))
    }

    pub(super) fn query_memory_bytes(pid: u32) -> Option<u64> {
        // SAFETY: Read-only limited query handle.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let _guard = OwnedHandle(handle);

        let mut counters = PROCESS_MEMORY_COUNTERS {
            cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        // SAFETY: `counters.cb` matches `size_of::<PROCESS_MEMORY_COUNTERS>()`.
        unsafe { GetProcessMemoryInfo(handle, &mut counters, counters.cb) }.ok()?;
        Some(counters.WorkingSetSize as u64)
    }

    pub(super) fn query_command_line(pid: u32) -> Option<String> {
        // SAFETY: Read-only limited query handle.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let _guard = OwnedHandle(handle);

        let mut buf_size: usize = 2048;
        for _ in 0..3 {
            let mut returned: u32 = 0;
            // Allocate `Vec<u64>` to guarantee 8-byte alignment for `UnicodeString`.
            let words = buf_size.div_ceil(size_of::<u64>());
            let mut aligned = vec![0u64; words];
            let byte_cap = aligned.len() * size_of::<u64>();
            let ptr = aligned.as_mut_ptr().cast::<c_void>();

            // SAFETY: `ptr` points to `byte_cap` writable, 8-byte-aligned bytes.
            let status = unsafe {
                NtQueryInformationProcess(
                    handle,
                    PROCESS_COMMAND_LINE_INFORMATION,
                    ptr,
                    byte_cap as u32,
                    &mut returned,
                )
            };

            if status >= 0 {
                if byte_cap < size_of::<UnicodeString>() {
                    return None;
                }
                // SAFETY: `aligned` is 8-byte aligned and at least `size_of::<UnicodeString>()`.
                let us = unsafe { &*(aligned.as_ptr().cast::<UnicodeString>()) };
                if us.length == 0 || us.buffer.is_null() {
                    return None;
                }
                let base_addr = aligned.as_ptr() as usize;
                let end_addr = base_addr + byte_cap;
                let str_addr = us.buffer as usize;
                let byte_len = usize::from(us.length);
                if str_addr < base_addr
                    || str_addr.checked_add(byte_len).is_none_or(|e| e > end_addr)
                    || str_addr % align_of::<u16>() != 0
                {
                    return None;
                }
                let u16_len = byte_len / 2;
                // SAFETY: Bounds and alignment inside `aligned` were verified above.
                let slice = unsafe { std::slice::from_raw_parts(us.buffer, u16_len) };
                return Some(String::from_utf16_lossy(slice));
            }

            let needed = returned as usize;
            if needed > buf_size && needed <= MAX_CMDLINE_BUFFER_BYTES {
                buf_size = needed;
            } else {
                return None;
            }
        }
        None
    }

    pub(super) fn list_top_level_windows_raw() -> Result<Vec<WindowInfo>, CollectorError> {
        let mut windows: Vec<WindowInfo> = Vec::new();
        let lparam = LPARAM(&mut windows as *mut Vec<WindowInfo> as isize);
        // Clear any stale thread-local Win32 error (e.g. ERROR_NO_MORE_FILES from
        // Toolhelp32) before calling `EnumWindows`, which may return FALSE in
        // non-interactive/headless window stations without setting LastError.
        // SAFETY: Thread-local Win32 error slot write.
        unsafe { SetLastError(NO_ERROR) };
        // SAFETY: `enum_windows_proc` only borrows `windows` during the synchronous
        // `EnumWindows` call on this thread.
        if let Err(err) = unsafe { EnumWindows(Some(enum_windows_proc), lparam) } {
            // SAFETY: Read thread-local Win32 error set by `EnumWindows`.
            let last_err = unsafe { GetLastError() };
            if is_headless_enum_windows_error(last_err.0) {
                return Ok(windows);
            }
            return Err(CollectorError::Other(format!("EnumWindows failed: {err}")));
        }
        Ok(windows)
    }

    unsafe extern "system" fn enum_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // SAFETY: `lparam` points to the caller's `Vec<WindowInfo>` for the
            // duration of `EnumWindows`.
            let out = unsafe { &mut *(lparam.0 as *mut Vec<WindowInfo>) };

            // SAFETY: Pure read-only window property queries (ADR-008 compliant).
            unsafe {
                if !IsWindowVisible(hwnd).as_bool() {
                    return BOOL(1);
                }
                let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
                if (ex_style & WS_EX_TOOLWINDOW.0) != 0 {
                    return BOOL(1);
                }

                let clamped_len =
                    clamp_window_text_len(GetWindowTextLengthW(hwnd), MAX_WINDOW_TITLE_CHARS);
                if clamped_len == 0 {
                    return BOOL(1);
                }
                let mut title_buf = vec![0u16; clamped_len + 1];
                let copied = GetWindowTextW(hwnd, &mut title_buf);
                if copied <= 0 {
                    return BOOL(1);
                }
                let copied_len = (copied as usize).min(title_buf.len());
                let title = String::from_utf16_lossy(&title_buf[..copied_len]);
                if title.trim().is_empty() {
                    return BOOL(1);
                }

                let mut class_buf = [0u16; 256];
                let class_len = GetClassNameW(hwnd, &mut class_buf);
                let class_name = if class_len > 0 {
                    let len = (class_len as usize).min(class_buf.len());
                    String::from_utf16_lossy(&class_buf[..len])
                } else {
                    String::new()
                };

                // Skip standard Windows desktop shell surfaces.
                if matches!(
                    class_name.as_str(),
                    "Progman" | "WorkerW" | "Shell_TrayWnd" | "Shell_SecondaryTrayWnd"
                ) {
                    return BOOL(1);
                }

                let mut rect = RECT::default();
                let _ = GetWindowRect(hwnd, &mut rect);
                let width = rect.right.saturating_sub(rect.left);
                let height = rect.bottom.saturating_sub(rect.top);
                if width <= 0 || height <= 0 {
                    return BOOL(1);
                }

                let mut pid: u32 = 0;
                GetWindowThreadProcessId(hwnd, Some(&mut pid));
                if pid == 0 {
                    return BOOL(1);
                }

                out.push(WindowInfo {
                    hwnd: hwnd.0 as isize,
                    pid,
                    title,
                    class_name,
                    visible: true,
                    rect: (rect.left, rect.top, width, height),
                });
            }

            BOOL(1)
        }))
        .unwrap_or(BOOL(1))
    }

    fn utf16_nul_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub(super) fn snapshot_processes() -> Result<ProcSnapshot, CollectorError> {
        Err(CollectorError::Unsupported(
            "native process inspection is only supported on Windows".to_string(),
        ))
    }

    pub(super) fn query_exe_path(_pid: u32) -> Option<String> {
        None
    }

    pub(super) fn query_memory_bytes(_pid: u32) -> Option<u64> {
        None
    }

    pub(super) fn query_command_line(_pid: u32) -> Option<String> {
        None
    }

    pub(super) fn list_top_level_windows_raw() -> Result<Vec<WindowInfo>, CollectorError> {
        Err(CollectorError::Unsupported(
            "native window discovery is only supported on Windows".to_string(),
        ))
    }
}

use platform::{
    list_top_level_windows_raw, query_command_line, query_exe_path, query_memory_bytes,
    snapshot_processes,
};
