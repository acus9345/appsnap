//! Structured snapshot diff engine (`unchanged` vs section-grouped `+`/`-`/`~`).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::log_group::{format_log_group, group_log_entries};
use crate::model::{
    LogEntry, MAX_VALUE_RENDER_CHARS, MetricsSection, NetRequest, SectionMask, Snapshot,
    SocketEntry, StorageItem, StorageKind, UiNode,
};
use crate::render::{
    format_bytes, format_log_entry, format_net_request, format_socket, format_storage_item,
    format_ui_node, sanitize_inline,
};

/// Kind of change represented by a single diff line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffKind {
    Added,
    Removed,
    Changed,
}

impl DiffKind {
    #[must_use]
    pub const fn prefix(self) -> char {
        match self {
            Self::Added => '+',
            Self::Removed => '-',
            Self::Changed => '~',
        }
    }
}

/// A single structured diff entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffKind,
    pub text: String,
}

/// Section-grouped diff between two snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SnapshotDiff {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub meta: Vec<DiffLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ui: Vec<DiffLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<DiffLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<DiffLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage: Vec<DiffLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<DiffLine>,
}

impl SnapshotDiff {
    /// Returns `true` when there are no differences across all compared sections.
    #[must_use]
    pub fn is_unchanged(&self) -> bool {
        self.meta.is_empty()
            && self.ui.is_empty()
            && self.logs.is_empty()
            && self.network.is_empty()
            && self.storage.is_empty()
            && self.metrics.is_empty()
    }
}

/// Compares two snapshots across the enabled sections in `sections`.
///
/// Volatile capture metadata (`captured_at`, `memory_bytes`) is intentionally
/// excluded so two captures of an unchanged application report `unchanged`.
#[must_use]
pub fn diff_snapshots(old: &Snapshot, new: &Snapshot, sections: SectionMask) -> SnapshotDiff {
    diff_with(old, new, sections, false)
}

/// Like [`diff_snapshots`], with repeated log lines collapsed among the added
/// and among the removed ones.
#[must_use]
pub fn diff_snapshots_compact(
    old: &Snapshot,
    new: &Snapshot,
    sections: SectionMask,
) -> SnapshotDiff {
    diff_with(old, new, sections, true)
}

fn diff_with(
    old: &Snapshot,
    new: &Snapshot,
    sections: SectionMask,
    collapse_logs: bool,
) -> SnapshotDiff {
    let mut diff = SnapshotDiff::default();

    diff_meta(old, new, &mut diff.meta);

    if sections.ui {
        diff_ui(&old.ui.nodes, &new.ui.nodes, &mut diff.ui);
    }
    if sections.logs {
        diff_logs(
            &old.logs.entries,
            &new.logs.entries,
            collapse_logs,
            &mut diff.logs,
        );
    }
    if sections.network {
        diff_requests(
            &old.network.requests,
            &new.network.requests,
            &mut diff.network,
        );
        diff_sockets(
            &old.network.sockets,
            &new.network.sockets,
            &mut diff.network,
        );
    }
    if sections.storage {
        diff_storage(&old.storage.items, &new.storage.items, &mut diff.storage);
    }
    if sections.metrics {
        diff_metrics(&old.metrics, &new.metrics, &mut diff.metrics);
    }

    diff
}

fn diff_meta(old: &Snapshot, new: &Snapshot, out: &mut Vec<DiffLine>) {
    if old.target.kind != new.target.kind {
        out.push(DiffLine {
            kind: DiffKind::Changed,
            text: format!("kind: {} -> {}", old.target.kind, new.target.kind),
        });
    }
    diff_opt_field(
        "url",
        old.target.url.as_deref(),
        new.target.url.as_deref(),
        out,
    );
    diff_opt_field(
        "title",
        old.target.title.as_deref(),
        new.target.title.as_deref(),
        out,
    );
    diff_opt_field(
        "focus",
        old.target.focus_ref.as_deref(),
        new.target.focus_ref.as_deref(),
        out,
    );
    if old.target.viewport != new.target.viewport {
        let fmt_vp = |v: Option<(u32, u32)>| {
            v.map_or_else(|| "none".to_string(), |(w, h)| format!("{w}x{h}"))
        };
        out.push(DiffLine {
            kind: DiffKind::Changed,
            text: format!(
                "viewport: {} -> {}",
                fmt_vp(old.target.viewport),
                fmt_vp(new.target.viewport)
            ),
        });
    }
}

fn diff_opt_field(name: &str, old: Option<&str>, new: Option<&str>, out: &mut Vec<DiffLine>) {
    if old == new {
        return;
    }
    match (old, new) {
        (None, Some(n)) => out.push(DiffLine {
            kind: DiffKind::Added,
            text: format!("{name}={}", sanitize_inline(n, MAX_VALUE_RENDER_CHARS)),
        }),
        (Some(o), None) => out.push(DiffLine {
            kind: DiffKind::Removed,
            text: format!("{name}={}", sanitize_inline(o, MAX_VALUE_RENDER_CHARS)),
        }),
        (Some(o), Some(n)) => out.push(DiffLine {
            kind: DiffKind::Changed,
            text: format!(
                "{name}: {} -> {}",
                sanitize_inline(o, MAX_VALUE_RENDER_CHARS),
                sanitize_inline(n, MAX_VALUE_RENDER_CHARS)
            ),
        }),
        (None, None) => {}
    }
}

fn ui_node_key(node: &UiNode, seen: &mut HashMap<String, usize>) -> String {
    let base = if !node.id.is_empty() {
        format!("id:{}", node.id)
    } else {
        format!("anon:{}:{}:{}", node.role, node.name, node.depth)
    };
    let occ = seen.entry(base.clone()).or_default();
    *occ += 1;
    if *occ == 1 {
        base
    } else {
        format!("{base}#{occ}")
    }
}

fn diff_ui(old_nodes: &[UiNode], new_nodes: &[UiNode], out: &mut Vec<DiffLine>) {
    let mut old_seen = HashMap::new();
    let old_keyed: Vec<(String, &UiNode)> = old_nodes
        .iter()
        .map(|n| (ui_node_key(n, &mut old_seen), n))
        .collect();
    let old_map: HashMap<&str, &UiNode> = old_keyed.iter().map(|(k, n)| (k.as_str(), *n)).collect();

    let mut new_seen = HashMap::new();
    let new_keyed: Vec<(String, &UiNode)> = new_nodes
        .iter()
        .map(|n| (ui_node_key(n, &mut new_seen), n))
        .collect();
    let new_map: HashMap<&str, &UiNode> = new_keyed.iter().map(|(k, n)| (k.as_str(), *n)).collect();

    for (key, old_node) in &old_keyed {
        if !new_map.contains_key(key.as_str()) {
            out.push(DiffLine {
                kind: DiffKind::Removed,
                text: format_ui_node(old_node, MAX_VALUE_RENDER_CHARS)
                    .trim_start()
                    .to_string(),
            });
        }
    }

    for (key, new_node) in &new_keyed {
        match old_map.get(key.as_str()) {
            None => out.push(DiffLine {
                kind: DiffKind::Added,
                text: format_ui_node(new_node, MAX_VALUE_RENDER_CHARS)
                    .trim_start()
                    .to_string(),
            }),
            Some(old_node) => {
                if old_node.role != new_node.role
                    || old_node.name != new_node.name
                    || old_node.value != new_node.value
                    || old_node.states != new_node.states
                {
                    let old_line = format_ui_node(old_node, MAX_VALUE_RENDER_CHARS);
                    let new_line = format_ui_node(new_node, MAX_VALUE_RENDER_CHARS);
                    out.push(DiffLine {
                        kind: DiffKind::Changed,
                        text: format!("{} -> {}", old_line.trim_start(), new_line.trim_start()),
                    });
                }
            }
        }
    }
}

type LogFingerprint<'a> = (u8, &'a str, &'a str, Option<&'a str>);
type RequestFingerprint<'a> = (&'a str, &'a str, Option<u16>, bool, Option<&'a str>);

fn log_fingerprint(entry: &LogEntry) -> LogFingerprint<'_> {
    let lvl = match entry.level {
        crate::model::LogLevel::Error => 0,
        crate::model::LogLevel::Warn => 1,
        crate::model::LogLevel::Info => 2,
        crate::model::LogLevel::Debug => 3,
    };
    (
        lvl,
        entry.source.as_str(),
        entry.message.as_str(),
        entry.location.as_deref(),
    )
}

fn diff_logs(
    old_logs: &[LogEntry],
    new_logs: &[LogEntry],
    collapse: bool,
    out: &mut Vec<DiffLine>,
) {
    let mut new_counts: HashMap<LogFingerprint<'_>, usize> = HashMap::new();
    for entry in new_logs {
        *new_counts.entry(log_fingerprint(entry)).or_default() += 1;
    }

    let mut old_counts: HashMap<LogFingerprint<'_>, usize> = HashMap::new();
    for entry in old_logs {
        *old_counts.entry(log_fingerprint(entry)).or_default() += 1;
    }

    let mut removed = Vec::new();
    let mut remaining_new = new_counts;
    for entry in old_logs {
        let fp = log_fingerprint(entry);
        if let Some(count) = remaining_new.get_mut(&fp) {
            if *count > 0 {
                *count -= 1;
                continue;
            }
        }
        removed.push(entry.clone());
    }

    let mut added = Vec::new();
    let mut remaining_old = old_counts;
    for entry in new_logs {
        let fp = log_fingerprint(entry);
        if let Some(count) = remaining_old.get_mut(&fp) {
            if *count > 0 {
                *count -= 1;
                continue;
            }
        }
        added.push(entry.clone());
    }

    for (kind, entries) in [(DiffKind::Removed, removed), (DiffKind::Added, added)] {
        if collapse {
            out.extend(group_log_entries(&entries).iter().map(|group| DiffLine {
                kind,
                text: format_log_group(group, &entries, MAX_VALUE_RENDER_CHARS),
            }));
        } else {
            out.extend(entries.iter().map(|entry| DiffLine {
                kind,
                text: format_log_entry(entry, MAX_VALUE_RENDER_CHARS),
            }));
        }
    }
}

fn request_fingerprint(req: &NetRequest) -> RequestFingerprint<'_> {
    (
        req.method.as_str(),
        req.url.as_str(),
        req.status,
        req.failed,
        req.error.as_deref(),
    )
}

fn diff_requests(old_reqs: &[NetRequest], new_reqs: &[NetRequest], out: &mut Vec<DiffLine>) {
    let mut new_counts: HashMap<RequestFingerprint<'_>, usize> = HashMap::new();
    for req in new_reqs {
        *new_counts.entry(request_fingerprint(req)).or_default() += 1;
    }

    let mut old_counts: HashMap<RequestFingerprint<'_>, usize> = HashMap::new();
    for req in old_reqs {
        *old_counts.entry(request_fingerprint(req)).or_default() += 1;
    }

    for req in old_reqs {
        let fp = request_fingerprint(req);
        if let Some(count) = new_counts.get_mut(&fp) {
            if *count > 0 {
                *count -= 1;
                continue;
            }
        }
        out.push(DiffLine {
            kind: DiffKind::Removed,
            text: format_net_request(req, MAX_VALUE_RENDER_CHARS),
        });
    }

    for req in new_reqs {
        let fp = request_fingerprint(req);
        if let Some(count) = old_counts.get_mut(&fp) {
            if *count > 0 {
                *count -= 1;
                continue;
            }
        }
        out.push(DiffLine {
            kind: DiffKind::Added,
            text: format_net_request(req, MAX_VALUE_RENDER_CHARS),
        });
    }
}

fn socket_key(sock: &SocketEntry) -> (String, String, Option<String>) {
    (
        sock.proto.to_ascii_lowercase(),
        sock.local.clone(),
        sock.remote.clone(),
    )
}

fn diff_sockets(old_socks: &[SocketEntry], new_socks: &[SocketEntry], out: &mut Vec<DiffLine>) {
    let old_map: BTreeMap<_, &SocketEntry> = old_socks.iter().map(|s| (socket_key(s), s)).collect();
    let new_map: BTreeMap<_, &SocketEntry> = new_socks.iter().map(|s| (socket_key(s), s)).collect();

    for (key, old_sock) in &old_map {
        if !new_map.contains_key(key) {
            out.push(DiffLine {
                kind: DiffKind::Removed,
                text: format_socket(old_sock, MAX_VALUE_RENDER_CHARS),
            });
        }
    }
    for (key, new_sock) in &new_map {
        match old_map.get(key) {
            None => out.push(DiffLine {
                kind: DiffKind::Added,
                text: format_socket(new_sock, MAX_VALUE_RENDER_CHARS),
            }),
            Some(old_sock) => {
                if old_sock.state != new_sock.state {
                    out.push(DiffLine {
                        kind: DiffKind::Changed,
                        text: format!(
                            "{} -> {}",
                            format_socket(old_sock, MAX_VALUE_RENDER_CHARS),
                            new_sock.state
                        ),
                    });
                }
            }
        }
    }
}

fn storage_key(
    item: &StorageItem,
) -> (
    StorageKind,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
) {
    let mut domain = None;
    let mut path = None;
    if item.kind == StorageKind::Cookie {
        for flag in &item.flags {
            if let Some(d) = flag.strip_prefix("domain=") {
                domain = Some(d.to_string());
            } else if let Some(p) = flag.strip_prefix("path=") {
                path = Some(p.to_string());
            }
        }
    }
    (
        item.kind,
        item.scope.clone(),
        domain,
        path,
        item.key.clone(),
    )
}

fn diff_storage(old_items: &[StorageItem], new_items: &[StorageItem], out: &mut Vec<DiffLine>) {
    let old_map: BTreeMap<_, &StorageItem> =
        old_items.iter().map(|i| (storage_key(i), i)).collect();
    let new_map: BTreeMap<_, &StorageItem> =
        new_items.iter().map(|i| (storage_key(i), i)).collect();

    for (key, old_item) in &old_map {
        if !new_map.contains_key(key) {
            out.push(DiffLine {
                kind: DiffKind::Removed,
                text: format_storage_item(old_item, MAX_VALUE_RENDER_CHARS),
            });
        }
    }
    for (key, new_item) in &new_map {
        match old_map.get(key) {
            None => out.push(DiffLine {
                kind: DiffKind::Added,
                text: format_storage_item(new_item, MAX_VALUE_RENDER_CHARS),
            }),
            Some(old_item) => {
                if old_item.value != new_item.value || old_item.flags != new_item.flags {
                    out.push(DiffLine {
                        kind: DiffKind::Changed,
                        text: format!(
                            "{} -> {}",
                            format_storage_item(old_item, MAX_VALUE_RENDER_CHARS),
                            format_storage_item(new_item, MAX_VALUE_RENDER_CHARS)
                        ),
                    });
                }
            }
        }
    }
}

fn diff_metrics(old: &MetricsSection, new: &MetricsSection, out: &mut Vec<DiffLine>) {
    if old == new {
        return;
    }

    for alert in &old.alerts {
        if !new.alerts.iter().any(|a| a.message == alert.message) {
            out.push(DiffLine {
                kind: DiffKind::Removed,
                text: format!(
                    "! {}",
                    sanitize_inline(&alert.message, MAX_VALUE_RENDER_CHARS)
                ),
            });
        }
    }
    for alert in &new.alerts {
        if !old.alerts.iter().any(|a| a.message == alert.message) {
            out.push(DiffLine {
                kind: DiffKind::Added,
                text: format!(
                    "! {}",
                    sanitize_inline(&alert.message, MAX_VALUE_RENDER_CHARS)
                ),
            });
        }
    }

    match (&old.current, &new.current) {
        (None, None) => {}
        (None, Some(cur)) => out.push(DiffLine {
            kind: DiffKind::Added,
            text: crate::metrics::format_sample_summary(cur),
        }),
        (Some(cur), None) => out.push(DiffLine {
            kind: DiffKind::Removed,
            text: crate::metrics::format_sample_summary(cur),
        }),
        (Some(a), Some(b)) => {
            if a.process_count != b.process_count {
                out.push(DiffLine {
                    kind: DiffKind::Changed,
                    text: format!("procs: {} -> {}", a.process_count, b.process_count),
                });
            }
            if significant_change(a.memory_bytes, b.memory_bytes, 10, 512 * 1024) {
                out.push(DiffLine {
                    kind: DiffKind::Changed,
                    text: format!(
                        "mem: {} -> {}",
                        format_bytes(a.memory_bytes),
                        format_bytes(b.memory_bytes)
                    ),
                });
            }
            if let (Some(c1), Some(c2)) = (a.cpu_pct_tenths, b.cpu_pct_tenths)
                && c1.abs_diff(c2) >= 200
            {
                out.push(DiffLine {
                    kind: DiffKind::Changed,
                    text: format!(
                        "cpu: {:.1}% -> {:.1}%",
                        f64::from(c1) / 10.0,
                        f64::from(c2) / 10.0
                    ),
                });
            }
            if let (Some(h1), Some(h2)) = (a.handles, b.handles)
                && significant_change(h1, h2, 20, 20)
            {
                out.push(DiffLine {
                    kind: DiffKind::Changed,
                    text: format!("handles: {h1} -> {h2}"),
                });
            }
            if let (Some(t1), Some(t2)) = (a.threads, b.threads)
                && significant_change(u64::from(t1), u64::from(t2), 20, 5)
            {
                out.push(DiffLine {
                    kind: DiffKind::Changed,
                    text: format!("threads: {t1} -> {t2}"),
                });
            }
            if significant_change(u64::from(a.open_sockets), u64::from(b.open_sockets), 20, 5) {
                out.push(DiffLine {
                    kind: DiffKind::Changed,
                    text: format!("sockets: {} -> {}", a.open_sockets, b.open_sockets),
                });
            }
        }
    }
}

fn significant_change(old_val: u64, new_val: u64, pct: u64, min_abs: u64) -> bool {
    let diff = old_val.abs_diff(new_val);
    if diff < min_abs {
        return false;
    }
    if old_val == 0 {
        return true;
    }
    (u128::from(diff) * 100) >= (u128::from(old_val) * u128::from(pct))
}

/// Renders a `SnapshotDiff` to compact `+`/`-`/`~` text, or `"unchanged"` when
/// there are no changes.
#[must_use]
pub fn render_diff(diff: &SnapshotDiff, budget_chars: Option<usize>) -> String {
    if diff.is_unchanged() {
        return "unchanged".to_string();
    }

    let sections: [(&str, &[DiffLine]); 6] = [
        ("meta", &diff.meta),
        ("ui", &diff.ui),
        ("logs", &diff.logs),
        ("network", &diff.network),
        ("storage", &diff.storage),
        ("metrics", &diff.metrics),
    ];

    let mut out = String::new();
    let mut emitted_lines = 0usize;
    let total_lines: usize = sections.iter().map(|(_, lines)| lines.len()).sum();

    for (name, lines) in sections {
        if lines.is_empty() {
            continue;
        }
        let header = format!("[{name}]");
        let sep = if out.is_empty() { "" } else { "\n\n" };
        if let Some(limit) = budget_chars {
            let notice_reserve = 56;
            if out.chars().count() + sep.len() + header.len() + notice_reserve > limit {
                break;
            }
        }
        out.push_str(sep);
        out.push_str(&header);

        for line in lines {
            let formatted = format!("\n{} {}", line.kind.prefix(), line.text);
            if let Some(limit) = budget_chars {
                let remaining_after = total_lines.saturating_sub(emitted_lines + 1);
                let reserve = if remaining_after > 0 { 56 } else { 0 };
                if out.chars().count() + formatted.chars().count() + reserve > limit {
                    let omitted = total_lines.saturating_sub(emitted_lines);
                    out.push_str(&format!("\n... (+{omitted} omitted; use --full)"));
                    return out;
                }
            }
            out.push_str(&formatted);
            emitted_lines += 1;
        }
    }

    let omitted = total_lines.saturating_sub(emitted_lines);
    if omitted > 0 {
        let notice = format!("\n... (+{omitted} omitted; use --full)");
        if let Some(limit) = budget_chars {
            if out.chars().count() + notice.chars().count() <= limit {
                out.push_str(&notice);
            } else if limit > 1 {
                let mut clipped: String = out.chars().take(limit - 1).collect();
                clipped.push('…');
                return clipped;
            } else {
                return out.chars().take(limit).collect();
            }
        } else {
            out.push_str(&notice);
        }
    }

    out
}

/// Line-based fallback diff for comparing two plain `.appsnap.txt` files.
/// Ignores the timestamped `# appsnap v1 | ...` header line and volatile
/// `mem=...` telemetry on `meta:` lines.
#[must_use]
pub fn diff_text_lines(old: &str, new: &str) -> String {
    fn normalize_line(line: &str) -> String {
        if let Some(rest) = line.strip_prefix("meta: ") {
            let kept: Vec<&str> = rest
                .split_whitespace()
                .filter(|tok| !tok.starts_with("mem="))
                .collect();
            format!("meta: {}", kept.join(" "))
        } else {
            line.to_string()
        }
    }

    fn normalize(text: &str) -> Vec<String> {
        text.lines()
            .filter(|line| !line.starts_with("# appsnap "))
            .map(normalize_line)
            .collect()
    }
    let old_lines = normalize(old);
    let new_lines = normalize(new);
    if old_lines == new_lines {
        return "unchanged".to_string();
    }

    let mut new_counts: HashMap<&str, usize> = HashMap::new();
    for line in &new_lines {
        *new_counts.entry(line.as_str()).or_default() += 1;
    }
    let mut old_counts: HashMap<&str, usize> = HashMap::new();
    for line in &old_lines {
        *old_counts.entry(line.as_str()).or_default() += 1;
    }

    let mut out = Vec::new();
    for line in &old_lines {
        if let Some(c) = new_counts.get_mut(line.as_str()) {
            if *c > 0 {
                *c -= 1;
                continue;
            }
        }
        out.push(format!("- {line}"));
    }
    for line in &new_lines {
        if let Some(c) = old_counts.get_mut(line.as_str()) {
            if *c > 0 {
                *c -= 1;
                continue;
            }
        }
        out.push(format!("+ {line}"));
    }

    if out.is_empty() {
        "unchanged".to_string()
    } else {
        out.join("\n")
    }
}
