//! Compact, deterministic, char-budgeted `.appsnap.txt` renderer and canonical
//! JSON formatter.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::log_group::{format_log_group, format_log_group_short, group_log_entries};
use crate::metrics::format_duration_ms;
use crate::model::{
    DEFAULT_BUDGET_CHARS, LogEntry, LogLevel, LogsSection, MAX_VALUE_RENDER_CHARS, MetricsSection,
    NetRequest, SectionMask, Snapshot, SocketEntry, StorageItem, StorageKind, UiNode,
};

/// Options controlling text rendering of a `Snapshot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenderOptions {
    pub sections: SectionMask,
    /// `Some(n)` enforces a strict character budget; `None` renders everything (`--full`).
    pub budget_chars: Option<usize>,
    /// Maximum characters rendered for a single value field.
    pub max_value_chars: usize,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            sections: SectionMask::all(),
            budget_chars: Some(DEFAULT_BUDGET_CHARS),
            max_value_chars: MAX_VALUE_RENDER_CHARS,
        }
    }
}

/// Renders a snapshot as canonical JSON.
pub fn render_json(snapshot: &Snapshot, pretty: bool) -> Result<String, serde_json::Error> {
    if pretty {
        serde_json::to_string_pretty(snapshot)
    } else {
        serde_json::to_string(snapshot)
    }
}

/// Renders a snapshot into the compact `.appsnap.txt` format, honoring
/// `opts.budget_chars` while prioritizing errors, alerts, focused controls,
/// failed requests, and listening sockets.
#[must_use]
pub fn render_text(snapshot: &Snapshot, opts: &RenderOptions) -> String {
    let header = render_header(snapshot, opts.max_value_chars);
    let mut blocks = build_section_blocks(snapshot, opts);

    if blocks.is_empty() {
        return clamp_to_budget(header, opts.budget_chars);
    }

    // Fast path: if `--full` or full rendering fits within budget, emit directly.
    let full = assemble_document(&header, &blocks);
    let Some(budget) = opts.budget_chars else {
        return full;
    };
    if full.chars().count() <= budget {
        return full;
    }

    // Budgeted path: reserve header + separator newlines, allocate remaining
    // characters proportionally across enabled sections with priority selection.
    let header_chars = header.chars().count();
    let sep_chars = blocks.len() * 2; // "\n\n" before each section
    if header_chars + sep_chars >= budget {
        return clamp_to_budget(header, Some(budget));
    }

    let available = budget - header_chars - sep_chars;
    let allocations = allocate_section_budgets(&blocks, available);

    for (block, sec_budget) in blocks.iter_mut().zip(allocations) {
        block.apply_budget(sec_budget);
    }

    let rendered = assemble_document(&header, &blocks);
    if rendered.chars().count() <= budget {
        return rendered;
    }

    // Final safety clamp if a very tight budget could not fit minimum headers.
    clamp_to_budget(rendered, Some(budget))
}

/// Renders a snapshot in full to compare it with `text`, a saved `.appsnap.txt`.
/// Repeated log lines are collapsed if they are in `text`.
#[must_use]
pub fn render_text_like(snapshot: &Snapshot, sections: SectionMask, text: &str) -> String {
    let collapsed = text
        .lines()
        .any(|line| line.starts_with("[logs] (") && line.contains(" from "));
    render_text(
        snapshot,
        &RenderOptions {
            sections,
            budget_chars: collapsed.then_some(usize::MAX),
            ..RenderOptions::default()
        },
    )
}

/// Renders a standalone `[logs]` section with error/warning priority budget
/// truncation, matching the `[logs]` formatting in [`render_text`].
#[must_use]
pub fn render_logs_text(
    logs: &LogsSection,
    redacted: bool,
    budget_chars: Option<usize>,
    max_value_chars: usize,
) -> String {
    let mut block = build_logs_block(logs, max_value_chars, budget_chars.is_some());
    let prefix = if redacted {
        ""
    } else {
        "# [WARNING: redaction disabled]\n"
    };
    let Some(budget) = budget_chars else {
        return format!("{prefix}{}", block.render());
    };
    let prefix_chars = prefix.chars().count();
    if prefix_chars >= budget {
        return clamp_to_budget(prefix.trim_end().to_string(), Some(budget));
    }
    block.apply_budget(budget - prefix_chars);
    let rendered = format!("{prefix}{}", block.render());
    clamp_to_budget(rendered, Some(budget))
}

/// Renders a standalone `[logs]` section with an optional `warn: <reason>`
/// prefix accounted for inside `budget_chars`.
#[must_use]
pub fn render_logs_text_with_warning(
    logs: &LogsSection,
    redacted: bool,
    reset_reason: Option<&str>,
    budget_chars: Option<usize>,
    max_value_chars: usize,
) -> String {
    let Some(reason) = reset_reason else {
        return render_logs_text(logs, redacted, budget_chars, max_value_chars);
    };
    let warn_prefix = format!("warn: {}\n", sanitize_inline(reason, max_value_chars));
    let Some(budget) = budget_chars else {
        let rendered = render_logs_text(logs, redacted, None, max_value_chars);
        return format!("{warn_prefix}{rendered}");
    };
    let warn_chars = warn_prefix.chars().count();
    if warn_chars >= budget {
        return clamp_to_budget(warn_prefix.trim_end().to_string(), Some(budget));
    }
    let rendered = render_logs_text(logs, redacted, Some(budget - warn_chars), max_value_chars);
    clamp_to_budget(format!("{warn_prefix}{rendered}"), Some(budget))
}

/// Formats a single [`LogEntry`] in compact `.appsnap.txt` log-line style.
#[must_use]
pub fn format_log_line(entry: &LogEntry, max_value_chars: usize) -> String {
    format_log_entry(entry, max_value_chars)
}

/// Selects indices from `logs.entries` that fit within `budget_chars` for a
/// headerless `--follow` batch using error/warning priority (preferring newer
/// entries within the same severity). Returns `(selected_indices_in_order, omitted_count)`.
#[must_use]
pub fn select_budgeted_log_indices(
    logs: &LogsSection,
    budget_chars: Option<usize>,
    max_value_chars: usize,
) -> (Vec<usize>, usize) {
    let block = build_logs_block(logs, max_value_chars, false);
    let total = block.effective_total;
    if block.items.is_empty() {
        return (Vec::new(), total);
    }
    let Some(budget) = budget_chars else {
        let selected: Vec<usize> = (0..block.items.len()).collect();
        let omitted = total.saturating_sub(selected.len());
        return (selected, omitted);
    };

    let notice_chars = |omitted: usize| -> usize {
        if omitted > 0 {
            format!("... (+{omitted} omitted; use --full)")
                .chars()
                .count()
        } else {
            0
        }
    };

    let all_chars: usize =
        block.items.iter().map(|it| it.chars).sum::<usize>() + block.items.len().saturating_sub(1);
    let all_omitted = total.saturating_sub(block.items.len());
    let all_total_chars = if all_omitted > 0 {
        all_chars + 1 + notice_chars(all_omitted)
    } else {
        all_chars
    };
    if all_total_chars <= budget {
        return ((0..block.items.len()).collect(), all_omitted);
    }

    let mut ranked: Vec<usize> = (0..block.items.len()).collect();
    ranked.sort_by_key(|&i| {
        let item = &block.items[i];
        (item.priority, item.tie_break, item.order)
    });

    let mut chosen = Vec::new();
    let mut sum_line_chars = 0usize;
    for idx in ranked {
        let next_sum = sum_line_chars + block.items[idx].chars;
        let next_count = chosen.len() + 1;
        let next_omitted = total.saturating_sub(next_count);
        let next_total = next_sum
            + (next_count - 1)
            + if next_omitted > 0 {
                1 + notice_chars(next_omitted)
            } else {
                0
            };
        if next_total <= budget {
            chosen.push(idx);
            sum_line_chars = next_sum;
        }
    }
    chosen.sort_unstable();
    let omitted = total.saturating_sub(chosen.len());
    (chosen, omitted)
}

fn render_header(snapshot: &Snapshot, max_val: usize) -> String {
    let mut out = String::new();
    let target_label = sanitize_inline(&snapshot.target.label, max_val);
    let _ = write!(
        out,
        "# appsnap v{} | {} | target: \"{}\" | kind: {}",
        snapshot.schema_version, snapshot.captured_at, target_label, snapshot.target.kind
    );
    if let Some(pid) = snapshot.target.pid {
        let _ = write!(out, " | pid: {pid}");
    }
    if !snapshot.redacted {
        out.push_str(" | [WARNING: redaction disabled]");
    }

    let mut meta_parts: Vec<String> = Vec::new();
    if let Some(url) = snapshot.target.url.as_deref().filter(|s| !s.is_empty()) {
        meta_parts.push(format!("url={}", sanitize_inline(url, max_val)));
    }
    if let Some((w, h)) = snapshot.target.viewport {
        meta_parts.push(format!("viewport={w}x{h}"));
    }
    if let Some(title) = snapshot.target.title.as_deref().filter(|s| !s.is_empty()) {
        meta_parts.push(format!("title=\"{}\"", sanitize_inline(title, max_val)));
    }
    if let Some(focus) = snapshot
        .target
        .focus_ref
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        meta_parts.push(format!("focus={}", sanitize_inline(focus, 64)));
    }
    if let Some(mem) = snapshot.target.memory_bytes {
        meta_parts.push(format!("mem={}", format_bytes(mem)));
    }
    if let Some(exe) = snapshot.target.exe.as_deref().filter(|s| !s.is_empty()) {
        meta_parts.push(format!("exe=\"{}\"", sanitize_inline(exe, max_val)));
    }
    for (k, v) in &snapshot.target.extra {
        meta_parts.push(format!(
            "{}=\"{}\"",
            sanitize_inline(k, 48),
            sanitize_inline(v, max_val)
        ));
    }

    if !meta_parts.is_empty() {
        out.push_str("\nmeta: ");
        out.push_str(&meta_parts.join(" "));
    }

    for warning in &snapshot.warnings {
        out.push_str("\nwarn: ");
        out.push_str(&sanitize_inline(warning, max_val));
    }

    out
}

#[derive(Debug, Clone)]
struct SectionItem {
    /// Original display order index.
    order: usize,
    /// Lower number = higher priority (0 = highest).
    priority: u8,
    /// Secondary tie-breaker (lower = preferred within same priority).
    tie_break: usize,
    /// Pre-formatted single line (without trailing newline).
    line: String,
    /// Cached character count of `line`.
    chars: usize,
    /// How many collected entries this line stands for.
    lines: usize,
    /// Used instead of `line` when only this fits the budget.
    short: Option<String>,
}

#[derive(Debug, Clone)]
enum SectionHeaderKind {
    Ui {
        total: usize,
    },
    Logs {
        total: usize,
        /// Number of lines after collapsing, when any were collapsed.
        groups: Option<usize>,
        errors: usize,
        warns: usize,
    },
    Network {
        total_items: usize,
        failed: usize,
        sockets: usize,
    },
    Storage {
        total: usize,
        counts: Vec<(&'static str, usize)>,
    },
    Metrics {
        sample_count: usize,
        window_ms: u64,
        process_count: u32,
        alert_count: usize,
    },
}

#[derive(Debug, Clone)]
struct SectionBlock {
    name: &'static str,
    header_kind: SectionHeaderKind,
    items: Vec<SectionItem>,
    /// Indices of currently selected items (kept in ascending `order`).
    selected: Vec<usize>,
    /// Total items before any collector-level cap.
    effective_total: usize,
    /// Collector-side truncation flag (even if all retained items are shown).
    collector_truncated: bool,
}

impl SectionBlock {
    fn new(
        name: &'static str,
        header_kind: SectionHeaderKind,
        items: Vec<SectionItem>,
        effective_total: usize,
        collector_truncated: bool,
    ) -> Self {
        let selected = (0..items.len()).collect();
        Self {
            name,
            header_kind,
            items,
            selected,
            effective_total,
            collector_truncated,
        }
    }

    fn omitted_count(&self) -> usize {
        let shown: usize = self.selected.iter().map(|&i| self.items[i].lines).sum();
        self.effective_total.saturating_sub(shown)
    }

    fn render_header(&self) -> String {
        let shown = self.selected.len();
        match &self.header_kind {
            SectionHeaderKind::Ui { total } => {
                format!("[ui] ({shown} shown / {total} total)")
            }
            SectionHeaderKind::Logs {
                total,
                groups,
                errors,
                warns,
            } => {
                if let Some(groups) = groups {
                    let of = if *groups > shown {
                        format!(" / {groups} groups")
                    } else {
                        String::new()
                    };
                    format!(
                        "[logs] ({shown} shown{of} from {total} lines, {errors} errors, {warns} warn)"
                    )
                } else if *total > shown {
                    format!("[logs] ({shown} shown / {total} total, {errors} errors, {warns} warn)")
                } else {
                    format!("[logs] ({shown} shown, {errors} errors, {warns} warn)")
                }
            }
            SectionHeaderKind::Network {
                total_items,
                failed,
                sockets,
            } => {
                if *total_items > shown {
                    format!(
                        "[network] ({shown} shown / {total_items} total, {failed} failed, {sockets} sockets)"
                    )
                } else {
                    format!("[network] ({shown} shown, {failed} failed, {sockets} sockets)")
                }
            }
            SectionHeaderKind::Storage { total, counts } => {
                if counts.is_empty() {
                    "[storage] (empty)".to_string()
                } else {
                    let summary = counts
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    if *total > shown {
                        format!("[storage] ({summary}; {shown}/{total} shown)")
                    } else {
                        format!("[storage] ({summary})")
                    }
                }
            }
            SectionHeaderKind::Metrics {
                sample_count,
                window_ms,
                process_count,
                alert_count,
            } => {
                if *sample_count == 0 {
                    "[metrics] (empty)".to_string()
                } else {
                    let alert_suffix = match *alert_count {
                        0 => String::new(),
                        1 => ", 1 alert".to_string(),
                        n => format!(", {n} alerts"),
                    };
                    if *sample_count == 1 {
                        format!("[metrics] (1 sample, procs={process_count}{alert_suffix})")
                    } else {
                        format!(
                            "[metrics] ({sample_count} samples / {}, procs={process_count}{alert_suffix})",
                            format_duration_ms(*window_ms)
                        )
                    }
                }
            }
        }
    }

    fn truncation_notice(&self) -> Option<String> {
        let omitted = self.omitted_count();
        if omitted > 0 {
            Some(format!(
                "... (+{omitted} omitted; use --full or --section {})",
                self.name
            ))
        } else if self.collector_truncated {
            Some("... (truncated at collector cap)".to_string())
        } else {
            None
        }
    }

    fn full_rendered_chars(&self) -> usize {
        let mut total = self.render_header().chars().count();
        for &idx in &self.selected {
            total += 1 + self.items[idx].chars;
        }
        if let Some(notice) = self.truncation_notice() {
            total += 1 + notice.chars().count();
        }
        total
    }

    fn apply_budget(&mut self, budget: usize) {
        if self.full_rendered_chars() <= budget {
            return;
        }

        // Reserve worst-case space for header and truncation notice so adding the
        // notice never pushes the section past `budget`.
        let max_omitted = self.effective_total;
        let worst_notice_len = format!(
            "... (+{max_omitted} omitted; use --full or --section {})",
            self.name
        )
        .chars()
        .count()
        .max("... (truncated at collector cap)".chars().count())
            + 1;
        // Header length can change slightly as `shown` shrinks; use max of current and empty header.
        let header_reserve = self.render_header().chars().count().max(64);
        let body_budget = budget.saturating_sub(header_reserve + worst_notice_len);

        let mut ranked: Vec<usize> = (0..self.items.len()).collect();
        ranked.sort_by_key(|&i| {
            let item = &self.items[i];
            (item.priority, item.tie_break, item.order)
        });

        let mut chosen = Vec::new();
        let mut used = 0usize;
        for idx in ranked {
            let mut cost = 1 + self.items[idx].chars;
            if used + cost > body_budget {
                if let Some(short) = self.items[idx].short.take() {
                    cost = 1 + short.chars().count();
                    self.items[idx].chars = cost - 1;
                    self.items[idx].line = short;
                }
            }
            if used + cost <= body_budget {
                chosen.push(idx);
                used += cost;
            }
        }
        chosen.sort_unstable();
        self.selected = chosen;

        // Refine downward if actual rendered size still slightly exceeds budget.
        while self.full_rendered_chars() > budget && !self.selected.is_empty() {
            // Drop the lowest-priority selected item.
            if let Some((pos, _)) = self.selected.iter().enumerate().max_by_key(|&(_, &idx)| {
                let item = &self.items[idx];
                (item.priority, item.tie_break, item.order)
            }) {
                self.selected.remove(pos);
            } else {
                break;
            }
        }
    }

    fn render(&self) -> String {
        let mut out = self.render_header();
        for &idx in &self.selected {
            out.push('\n');
            out.push_str(&self.items[idx].line);
        }
        if let Some(notice) = self.truncation_notice() {
            out.push('\n');
            out.push_str(&notice);
        }
        out
    }
}

/// Builds the `[logs]` block. With `collapse`, repeated and near-identical lines
/// share one item; without it (`--full`, `--follow`) items match `logs.entries`.
fn build_logs_block(logs: &LogsSection, max_val: usize, collapse: bool) -> SectionBlock {
    let errors = logs
        .entries
        .iter()
        .filter(|e| e.level == LogLevel::Error)
        .count();
    let warns = logs
        .entries
        .iter()
        .filter(|e| e.level == LogLevel::Warn)
        .count();
    // Level, entries covered, index of the newest one, text, shorter text.
    let rows: Vec<(LogLevel, usize, usize, String, Option<String>)> = if collapse {
        group_log_entries(&logs.entries)
            .iter()
            .map(|g| {
                let line = format_log_group(g, &logs.entries, max_val);
                let short = format_log_group_short(g, &logs.entries, max_val);
                (logs.entries[g.newest].level, g.count, g.newest, line, short)
            })
            .collect()
    } else {
        logs.entries
            .iter()
            .enumerate()
            .map(|(i, e)| (e.level, 1, i, format_log_entry(e, max_val), None))
            .collect()
    };
    let len = rows.len();
    let items: Vec<SectionItem> = rows
        .into_iter()
        .enumerate()
        .map(|(i, (level, lines, newest, line, short))| {
            let priority = match level {
                LogLevel::Error => 0,
                LogLevel::Warn => 1,
                LogLevel::Info => 2,
                LogLevel::Debug => 3,
            };
            let chars = line.chars().count();
            SectionItem {
                order: i,
                priority,
                // Prefer newer log lines within the same severity.
                tie_break: logs.entries.len().saturating_sub(newest),
                line,
                chars,
                lines,
                short,
            }
        })
        .collect();
    let total = logs.effective_total();
    SectionBlock::new(
        "logs",
        SectionHeaderKind::Logs {
            total,
            groups: (len < logs.entries.len()).then_some(len),
            errors,
            warns,
        },
        items,
        total,
        logs.truncated,
    )
}

fn build_section_blocks(snapshot: &Snapshot, opts: &RenderOptions) -> Vec<SectionBlock> {
    let mut blocks = Vec::new();
    let max_val = opts.max_value_chars;

    if opts.sections.ui {
        let items: Vec<SectionItem> = snapshot
            .ui
            .nodes
            .iter()
            .enumerate()
            .map(|(i, node)| {
                let line = format_ui_node(node, max_val);
                let priority = if node.is_high_priority() {
                    0
                } else if node.is_interactive_or_landmark() {
                    1
                } else {
                    2
                };
                let chars = line.chars().count();
                SectionItem {
                    order: i,
                    priority,
                    tie_break: i,
                    line,
                    chars,
                    lines: 1,
                    short: None,
                }
            })
            .collect();
        let total = snapshot.ui.effective_total();
        blocks.push(SectionBlock::new(
            "ui",
            SectionHeaderKind::Ui { total },
            items,
            total,
            snapshot.ui.truncated,
        ));
    }

    if opts.sections.logs {
        blocks.push(build_logs_block(
            &snapshot.logs,
            max_val,
            opts.budget_chars.is_some(),
        ));
    }

    if opts.sections.network {
        let failed = snapshot
            .network
            .requests
            .iter()
            .filter(|r| r.is_failed_or_error())
            .count();
        let sockets_count = snapshot.network.effective_total_sockets();
        let total_items = snapshot.network.effective_total_requests()
            + snapshot.network.effective_total_sockets();
        let mut items =
            Vec::with_capacity(snapshot.network.requests.len() + snapshot.network.sockets.len());
        for (i, req) in snapshot.network.requests.iter().enumerate() {
            let line = format_net_request(req, max_val);
            let priority = if req.is_failed_or_error() { 0 } else { 2 };
            let chars = line.chars().count();
            items.push(SectionItem {
                order: i,
                priority,
                tie_break: i,
                line,
                chars,
                lines: 1,
                short: None,
            });
        }
        let offset = snapshot.network.requests.len();
        for (j, sock) in snapshot.network.sockets.iter().enumerate() {
            let line = format_socket(sock, max_val);
            let priority = if sock.is_listening() { 0 } else { 1 };
            let chars = line.chars().count();
            items.push(SectionItem {
                order: offset + j,
                priority,
                tie_break: j,
                line,
                chars,
                lines: 1,
                short: None,
            });
        }
        blocks.push(SectionBlock::new(
            "network",
            SectionHeaderKind::Network {
                total_items,
                failed,
                sockets: sockets_count,
            },
            items,
            total_items,
            snapshot.network.truncated,
        ));
    }

    if opts.sections.storage {
        let mut count_map: BTreeMap<StorageKind, usize> = BTreeMap::new();
        for item in &snapshot.storage.items {
            *count_map.entry(item.kind).or_default() += 1;
        }
        let counts: Vec<(&'static str, usize)> = count_map
            .into_iter()
            .map(|(k, v)| (k.summary_label(), v))
            .collect();
        let items: Vec<SectionItem> = snapshot
            .storage
            .items
            .iter()
            .enumerate()
            .map(|(i, item)| {
                let line = format_storage_item(item, max_val);
                let priority = match item.kind {
                    StorageKind::LocalStorage
                    | StorageKind::SessionStorage
                    | StorageKind::Cookie => 0,
                    StorageKind::IndexedDb
                    | StorageKind::SqliteTable
                    | StorageKind::CacheStorage => 1,
                    StorageKind::File | StorageKind::Env => 2,
                };
                let chars = line.chars().count();
                SectionItem {
                    order: i,
                    priority,
                    tie_break: i,
                    line,
                    chars,
                    lines: 1,
                    short: None,
                }
            })
            .collect();
        let total = snapshot.storage.effective_total();
        blocks.push(SectionBlock::new(
            "storage",
            SectionHeaderKind::Storage { total, counts },
            items,
            total,
            snapshot.storage.truncated,
        ));
    }

    if opts.sections.metrics && (!snapshot.metrics.is_empty() || opts.sections.enabled_count() == 1)
    {
        let items = build_metrics_items(&snapshot.metrics, max_val);
        let total = items.len();
        let process_count = snapshot
            .metrics
            .current
            .as_ref()
            .map_or(0, |c| c.process_count);
        blocks.push(SectionBlock::new(
            "metrics",
            SectionHeaderKind::Metrics {
                sample_count: snapshot.metrics.sample_count,
                window_ms: snapshot.metrics.window_ms,
                process_count,
                alert_count: snapshot.metrics.alerts.len(),
            },
            items,
            total,
            false,
        ));
    }

    blocks
}

/// Allocates `available` characters proportionally across sections while
/// redistributing unused surplus from smaller sections to larger ones.
fn allocate_section_budgets(blocks: &[SectionBlock], available: usize) -> Vec<usize> {
    let n = blocks.len();
    if n == 0 {
        return Vec::new();
    }
    let needs: Vec<usize> = blocks
        .iter()
        .map(SectionBlock::full_rendered_chars)
        .collect();
    let mut alloc = vec![0usize; n];
    let mut remaining = available;

    // Guarantee a modest floor per section when space allows so every enabled
    // section displays its summary header and top-priority entry.
    let floor = (available / n).min(240);
    for (i, &need) in needs.iter().enumerate() {
        let grant = need.min(floor).min(remaining);
        alloc[i] = grant;
        remaining = remaining.saturating_sub(grant);
    }

    // Distribute remaining characters proportionally to remaining unmet need.
    for _ in 0..4 {
        if remaining == 0 {
            break;
        }
        let unmet_total: usize = needs
            .iter()
            .zip(&alloc)
            .map(|(need, got)| need.saturating_sub(*got))
            .sum();
        if unmet_total == 0 {
            break;
        }
        let pool = remaining;
        let mut distributed = 0usize;
        for (i, &need) in needs.iter().enumerate() {
            let unmet = need.saturating_sub(alloc[i]);
            if unmet == 0 {
                continue;
            }
            let share = ((pool as u128 * unmet as u128) / unmet_total as u128) as usize;
            let grant = share.min(unmet).min(remaining - distributed);
            alloc[i] += grant;
            distributed += grant;
        }
        remaining = remaining.saturating_sub(distributed);
        if distributed == 0 {
            // Give leftover single characters to the first section that still needs space.
            for (i, &need) in needs.iter().enumerate() {
                if remaining == 0 {
                    break;
                }
                let unmet = need.saturating_sub(alloc[i]);
                if unmet > 0 {
                    let grant = unmet.min(remaining);
                    alloc[i] += grant;
                    remaining -= grant;
                }
            }
            break;
        }
    }

    alloc
}

fn assemble_document(header: &str, blocks: &[SectionBlock]) -> String {
    let mut out = String::from(header);
    for block in blocks {
        out.push_str("\n\n");
        out.push_str(&block.render());
    }
    out
}

fn clamp_to_budget(text: String, budget: Option<usize>) -> String {
    let Some(limit) = budget else {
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

pub(crate) fn format_ui_node(node: &UiNode, max_val: usize) -> String {
    let indent = "  ".repeat(usize::from(node.depth.min(16)));
    let mut line = format!("{indent}{} {}", node.id, node.role);
    if !node.name.is_empty() {
        let _ = write!(line, " \"{}\"", sanitize_inline(&node.name, max_val));
    }
    if let Some(val) = node.value.as_deref() {
        let formatted = format_value_token(val, max_val);
        let _ = write!(line, " = {formatted}");
    }
    if !node.states.is_empty() {
        let states = node
            .states
            .iter()
            .map(|s| sanitize_inline(s, 32))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(line, " [{states}]");
    }
    line
}

pub(crate) fn format_log_entry(entry: &LogEntry, max_val: usize) -> String {
    let mut line = String::new();
    if let Some(ts) = entry.timestamp.as_deref().filter(|s| !s.is_empty()) {
        line.push_str(&sanitize_inline(ts, 32));
        line.push(' ');
    }
    let _ = write!(
        line,
        "{} [{}] {}",
        entry.level.short_tag(),
        sanitize_inline(&entry.source, 32),
        sanitize_inline(&entry.message, max_val)
    );
    if let Some(loc) = entry.location.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(line, " ({})", sanitize_inline(loc, 96));
    }
    line
}

pub(crate) fn format_net_request(req: &NetRequest, max_val: usize) -> String {
    let mut line = String::new();
    let status_str = req
        .status
        .map_or_else(|| "---".to_string(), |code| code.to_string());
    if req.is_failed_or_error() {
        let _ = write!(
            line,
            "FAIL {status_str} {:<4} {}",
            req.method,
            sanitize_inline(&req.url, max_val)
        );
    } else {
        let _ = write!(
            line,
            "{status_str:<8} {:<4} {}",
            req.method,
            sanitize_inline(&req.url, max_val)
        );
    }
    if let Some(ms) = req.duration_ms {
        let _ = write!(line, " {ms}ms");
    }
    if let Some(bytes) = req.bytes {
        let _ = write!(line, " {}", format_bytes(bytes));
    }
    if let Some(err) = req.error.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(line, " err=\"{}\"", sanitize_inline(err, max_val));
    }
    if let Some(body) = req.body_preview.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(line, " body=\"{}\"", sanitize_inline(body, max_val));
    }
    line
}

pub(crate) fn format_socket(sock: &SocketEntry, max_val: usize) -> String {
    let proto_prefix = if sock.proto.eq_ignore_ascii_case("tcp")
        || sock.proto.eq_ignore_ascii_case("tcp4")
        || sock.proto.eq_ignore_ascii_case("tcp6")
        || sock.proto.is_empty()
    {
        String::new()
    } else {
        format!("{} ", sock.proto.to_ascii_uppercase())
    };
    let mut line = format!(
        "sock {proto_prefix}{:<11} {}",
        sock.state,
        sanitize_inline(&sock.local, max_val)
    );
    if let Some(remote) = sock.remote.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(line, " -> {}", sanitize_inline(remote, max_val));
    }
    line
}

pub(crate) fn format_storage_item(item: &StorageItem, max_val: usize) -> String {
    let tag = item.kind.short_tag();
    let key = sanitize_inline(&item.key, 96);
    let mut line = match item.kind {
        StorageKind::IndexedDb | StorageKind::SqliteTable => {
            format!("{tag} {key}: {}", sanitize_inline(&item.value, max_val))
        }
        _ => {
            let val = format_value_token(&item.value, max_val);
            format!("{tag:<3} {key} = {val}")
        }
    };
    if let Some(scope) = item.scope.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(line, " [{}]", sanitize_inline(scope, 64));
    }
    if !item.flags.is_empty() {
        let flags = item
            .flags
            .iter()
            .map(|f| sanitize_inline(f, 48))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(line, " ({flags})");
    }
    line
}

fn build_metrics_items(metrics: &MetricsSection, max_val: usize) -> Vec<SectionItem> {
    let mut items = Vec::new();
    for (idx, alert) in metrics.alerts.iter().enumerate() {
        let line = format!("! {}", sanitize_inline(&alert.message, max_val));
        let chars = line.chars().count();
        items.push(SectionItem {
            order: idx,
            priority: 0,
            tie_break: idx,
            line,
            chars,
            lines: 1,
            short: None,
        });
    }

    if let Some(cur) = &metrics.current {
        let range = if metrics.sample_count > 1 {
            metrics.min.as_ref().zip(metrics.max.as_ref())
        } else {
            None
        };

        let mut line1_parts = Vec::new();
        if let Some(cpu) = cur.cpu_pct_tenths {
            let mut part = format!("cpu={:.1}%", f64::from(cpu) / 10.0);
            if let Some((min, max)) = range
                && let (Some(lo), Some(hi)) = (min.cpu_pct_tenths, max.cpu_pct_tenths)
            {
                let _ = write!(
                    part,
                    " (min {:.1}%, max {:.1}%)",
                    f64::from(lo) / 10.0,
                    f64::from(hi) / 10.0
                );
            }
            line1_parts.push(part);
        }

        let mut mem_part = format!("mem={}", format_bytes(cur.memory_bytes));
        if let Some((min, max)) = range {
            let _ = write!(
                mem_part,
                " (min {}, max {})",
                format_bytes(min.memory_bytes),
                format_bytes(max.memory_bytes)
            );
        }
        line1_parts.push(mem_part);

        let mut line2_parts = Vec::new();
        if let Some(handles) = cur.handles {
            let mut part = format!("handles={handles}");
            if let Some((min, max)) = range
                && let (Some(lo), Some(hi)) = (min.handles, max.handles)
            {
                let _ = write!(part, " (min {lo}, max {hi})");
            }
            line2_parts.push(part);
        }
        if let Some(threads) = cur.threads {
            let mut part = format!("threads={threads}");
            if let Some((min, max)) = range
                && let (Some(lo), Some(hi)) = (min.threads, max.threads)
            {
                let _ = write!(part, " (min {lo}, max {hi})");
            }
            line2_parts.push(part);
        }
        let mut sock_part = format!("sockets={}", cur.open_sockets);
        if let Some((min, max)) = range {
            let _ = write!(
                sock_part,
                " (min {}, max {})",
                min.open_sockets, max.open_sockets
            );
        }
        line2_parts.push(sock_part);

        // On single-sample captures with no range, keep all metrics on one compact line.
        let lines = if range.is_some() {
            vec![line1_parts.join(" "), line2_parts.join(" ")]
        } else {
            let mut combined = line1_parts;
            combined.extend(line2_parts);
            vec![combined.join(" ")]
        };

        let base_order = items.len();
        for (i, line) in lines.into_iter().enumerate() {
            let chars = line.chars().count();
            items.push(SectionItem {
                order: base_order + i,
                priority: 1,
                tie_break: i,
                line,
                chars,
                lines: 1,
                short: None,
            });
        }
    }

    items
}

fn format_value_token(value: &str, max_val: usize) -> String {
    let clean = sanitize_inline(value, max_val);
    if crate::redact::is_exact_redacted_sentinel(&clean) {
        clean
    } else {
        format!("\"{clean}\"")
    }
}

pub(crate) fn sanitize_inline(input: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_chars));
    let mut count = 0usize;
    let mut truncated = false;
    let mut last_was_space = false;
    for ch in input.chars() {
        let normalized = if ch.is_control() { ' ' } else { ch };
        if normalized == ' ' && last_was_space {
            continue;
        }
        last_was_space = normalized == ' ';
        if count >= max_chars {
            truncated = true;
            break;
        }
        out.push(normalized);
        count += 1;
    }
    let trimmed = out.trim();
    if truncated {
        let mut s: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('…');
        s
    } else {
        trimmed.to_string()
    }
}

/// Formats a byte count compactly (`B`, `KB`, `MB`, `GB`).
#[must_use]
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1}GB", b / GB)
    } else if b >= MB {
        if bytes % (1024 * 1024) == 0 {
            format!("{}MB", bytes / (1024 * 1024))
        } else {
            format!("{:.1}MB", b / MB)
        }
    } else if b >= KB {
        format!("{:.1}KB", b / KB)
    } else {
        format!("{bytes}B")
    }
}
