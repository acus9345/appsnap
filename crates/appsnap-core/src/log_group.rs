//! Incremental and batch log-line grouping for collapsing repeated or
//! near-identical log entries in snapshots, diffs, and follow streams.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};

use crate::model::{LogEntry, LogLevel};
use crate::redact;
use crate::render::{format_log_entry, sanitize_inline};

/// Normalized grouping key for collapsing repeated or near-identical log entries.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LogGroupKey {
    pub level: LogLevel,
    pub source: String,
    pub pattern: String,
    pub location: Option<String>,
}

/// Collapsed group of one or more identical or near-identical [`LogEntry`] items.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogGroup {
    pub level: LogLevel,
    pub source: String,
    /// Normalized message template with variable tokens replaced by `<num>`,
    /// `<id>`, `<ts>`, `<ip>`, or `<path>`.
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Total number of raw entries collapsed into this group (`>= 1`).
    pub count: usize,
    /// Earliest observed timestamp among entries in this group, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_timestamp: Option<String>,
    /// Latest observed timestamp among entries in this group, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_timestamp: Option<String>,
    /// Representative original [`LogEntry`] for this group (redacted when redaction is enabled).
    pub example: LogEntry,
}

impl LogGroup {
    /// Returns the [`LogGroupKey`] identifying this group.
    #[must_use]
    pub fn key(&self) -> LogGroupKey {
        LogGroupKey {
            level: self.level,
            source: self.source.clone(),
            pattern: self.pattern.clone(),
            location: self.location.clone(),
        }
    }

    /// Returns `true` when two or more entries have been collapsed into this group.
    #[must_use]
    pub const fn is_collapsed(&self) -> bool {
        self.count > 1
    }

    /// Formats this group as a single compact `.appsnap.txt` line.
    #[must_use]
    pub fn format_line(&self, max_val: usize) -> String {
        format_log_group(self, max_val)
    }
}

/// Result returned by [`LogGrouper::push`] / [`LogGrouper::push_ref`] describing
/// whether a new group was started or an existing group's count incremented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogGroupUpdate {
    /// Index of the affected [`LogGroup`] in [`LogGrouper::groups`].
    pub index: usize,
    /// Updated occurrence count for the group (`1` if newly created, `>= 2` if incremented).
    pub count: usize,
    /// `true` when the entry created a new group; `false` when it merged into an existing group.
    pub is_new: bool,
}

/// Incremental log-entry grouper usable across snapshot rendering, diffing, and
/// streaming follow mode (`appsnap logs --follow`).
///
/// Redaction is **enabled by default** (`redact = true`) so streaming callers
/// never retain raw secrets in `pattern` or `example`. Call
/// [`LogGrouper::with_redact(false)`](Self::with_redact) when operating on
/// already-processed snapshots (to preserve `--no-redact` behavior).
#[derive(Debug, Clone)]
pub struct LogGrouper {
    groups: Vec<LogGroup>,
    index_by_key: HashMap<LogGroupKey, usize>,
    redact: bool,
    total_entries: usize,
}

impl Default for LogGrouper {
    fn default() -> Self {
        Self::new()
    }
}

impl LogGrouper {
    /// Creates an empty [`LogGrouper`] with default-on secret redaction.
    #[must_use]
    pub fn new() -> Self {
        Self {
            groups: Vec::new(),
            index_by_key: HashMap::new(),
            redact: true,
            total_entries: 0,
        }
    }

    /// Enables or disables automatic secret redaction on incoming entries.
    #[must_use]
    pub const fn with_redact(mut self, redact: bool) -> Self {
        self.redact = redact;
        self
    }

    /// Builds a grouper from an iterator of entries using default-on redaction.
    #[must_use]
    pub fn from_entries<I: IntoIterator<Item = LogEntry>>(entries: I) -> Self {
        let mut grouper = Self::new();
        grouper.extend(entries);
        grouper
    }

    /// Pushes an owned [`LogEntry`] into the grouper, returning the updated group index and count.
    pub fn push(&mut self, mut entry: LogEntry) -> LogGroupUpdate {
        if self.redact {
            redact::redact_log_entry(&mut entry);
        }
        let key = build_group_key(&entry);
        let ts = entry.timestamp.clone();
        self.insert_or_increment(key, ts.as_deref(), || entry)
    }

    /// Pushes a borrowed [`LogEntry`] into the grouper, avoiding cloning `example`
    /// when the entry collapses into an existing group and redaction is disabled.
    pub fn push_ref(&mut self, entry: &LogEntry) -> LogGroupUpdate {
        if self.redact {
            return self.push(entry.clone());
        }
        let key = build_group_key(entry);
        self.insert_or_increment(key, entry.timestamp.as_deref(), || entry.clone())
    }

    fn insert_or_increment<F>(
        &mut self,
        key: LogGroupKey,
        raw_ts: Option<&str>,
        build_example: F,
    ) -> LogGroupUpdate
    where
        F: FnOnce() -> LogEntry,
    {
        self.total_entries = self.total_entries.saturating_add(1);

        if let Some(&idx) = self.index_by_key.get(&key) {
            let group = &mut self.groups[idx];
            group.count = group.count.saturating_add(1);
            update_group_timestamps(group, raw_ts);
            return LogGroupUpdate {
                index: idx,
                count: group.count,
                is_new: false,
            };
        }

        let idx = self.groups.len();
        let first_ts = clean_timestamp(raw_ts);
        let group = LogGroup {
            level: key.level,
            source: key.source.clone(),
            pattern: key.pattern.clone(),
            location: key.location.clone(),
            count: 1,
            first_timestamp: first_ts.clone(),
            last_timestamp: first_ts,
            example: build_example(),
        };
        self.index_by_key.insert(key, idx);
        self.groups.push(group);

        LogGroupUpdate {
            index: idx,
            count: 1,
            is_new: true,
        }
    }

    /// Pushes all entries from an iterator into the grouper.
    pub fn extend<I: IntoIterator<Item = LogEntry>>(&mut self, entries: I) {
        for entry in entries {
            self.push(entry);
        }
    }

    /// Returns all groups in order of first appearance.
    #[must_use]
    pub fn groups(&self) -> &[LogGroup] {
        &self.groups
    }

    /// Consumes the grouper and returns all groups in order of first appearance.
    #[must_use]
    pub fn into_groups(self) -> Vec<LogGroup> {
        self.groups
    }

    /// Looks up a group by the index returned in [`LogGroupUpdate::index`].
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&LogGroup> {
        self.groups.get(index)
    }

    /// Number of distinct log groups currently tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.groups.len()
    }

    /// Returns `true` when no log entries have been pushed yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Total number of raw log entries observed across all groups.
    #[must_use]
    pub const fn total_entries(&self) -> usize {
        self.total_entries
    }

    /// Formats the group at `index` into a compact display line, if present.
    #[must_use]
    pub fn format_group(&self, index: usize, max_val: usize) -> Option<String> {
        self.groups.get(index).map(|g| format_log_group(g, max_val))
    }

    /// Resets all tracked groups and counters.
    pub fn clear(&mut self) {
        self.groups.clear();
        self.index_by_key.clear();
        self.total_entries = 0;
    }
}

/// Groups a slice of already-collected [`LogEntry`] items in order of first
/// appearance without altering their redaction state.
#[must_use]
pub fn group_log_entries(entries: &[LogEntry]) -> Vec<LogGroup> {
    let mut grouper = LogGrouper::new().with_redact(false);
    for entry in entries {
        grouper.push_ref(entry);
    }
    grouper.into_groups()
}

/// Like [`group_log_entries`], with the indices of the entries in each group.
pub(crate) fn group_with_members(entries: &[LogEntry]) -> Vec<(LogGroup, Vec<usize>)> {
    let mut grouper = LogGrouper::new().with_redact(false);
    let mut members: Vec<Vec<usize>> = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let update = grouper.push_ref(entry);
        if update.is_new {
            members.push(Vec::new());
        }
        members[update.index].push(i);
    }
    grouper.into_groups().into_iter().zip(members).collect()
}

/// Formats a [`LogGroup`] as a single compact line.
///
/// - Groups with `count <= 1` render identically to [`format_log_entry`].
/// - Groups with `count >= 2` render as
///   `<LVL> ×<count> (<first>–<last>) [<source>] <pattern> (e.g. "<example>") (<loc>)`.
#[must_use]
pub fn format_log_group(group: &LogGroup, max_val: usize) -> String {
    if group.count <= 1 {
        return format_log_entry(&group.example, max_val);
    }

    let mut line = String::new();
    let _ = write!(line, "{} ×{}", group.level.short_tag(), group.count);
    append_time_range(
        &mut line,
        group.first_timestamp.as_deref(),
        group.last_timestamp.as_deref(),
    );
    append_group_body(&mut line, group, max_val);
    line
}

/// Formats a count-changed diff summary for a [`LogGroup`] whose occurrence
/// count changed between two snapshots.
#[must_use]
pub(crate) fn format_log_group_diff(
    old_group: &LogGroup,
    new_group: &LogGroup,
    max_val: usize,
) -> String {
    if old_group.count == 1 && new_group.count == 1 {
        return format!(
            "{} -> {}",
            format_log_entry(&old_group.example, max_val),
            format_log_entry(&new_group.example, max_val)
        );
    }

    let mut line = String::new();
    if old_group.count == new_group.count {
        let _ = write!(line, "{} ×{}", new_group.level.short_tag(), new_group.count);
        let old_range = format_time_range(
            old_group.first_timestamp.as_deref(),
            old_group.last_timestamp.as_deref(),
        );
        let new_range = format_time_range(
            new_group.first_timestamp.as_deref(),
            new_group.last_timestamp.as_deref(),
        );
        match (old_range, new_range) {
            (Some(o), Some(n)) if o != n => {
                let _ = write!(line, " ({o} -> {n})");
            }
            (Some(r), _) | (_, Some(r)) => {
                let _ = write!(line, " ({r})");
            }
            (None, None) => {}
        }
    } else {
        let _ = write!(
            line,
            "{} ×{} -> ×{}",
            new_group.level.short_tag(),
            old_group.count,
            new_group.count
        );
        let first = new_group
            .first_timestamp
            .as_deref()
            .or(old_group.first_timestamp.as_deref());
        let last = new_group
            .last_timestamp
            .as_deref()
            .or(old_group.last_timestamp.as_deref());
        append_time_range(&mut line, first, last);
    }
    append_group_body(&mut line, new_group, max_val);
    line
}

fn append_group_body(line: &mut String, group: &LogGroup, max_val: usize) {
    let source = sanitize_inline(&group.source, 32);
    if !source.is_empty() {
        let _ = write!(line, " [{source}]");
    }

    let pattern = sanitize_inline(&group.pattern, max_val);
    let _ = write!(line, " {pattern}");

    let example_msg = sanitize_inline(&group.example.message, max_val);
    if !example_msg.is_empty() && example_msg != pattern {
        let _ = write!(line, " (e.g. \"{example_msg}\")");
    }

    if let Some(loc) = group
        .example
        .location
        .as_deref()
        .or(group.location.as_deref())
        .filter(|s| !s.is_empty())
    {
        let _ = write!(line, " ({})", sanitize_inline(loc, 96));
    }
}

fn format_time_range(first: Option<&str>, last: Option<&str>) -> Option<String> {
    match (
        first.map(str::trim).filter(|s| !s.is_empty()),
        last.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(f), Some(l)) => {
            let f_clean = sanitize_inline(f, 32);
            let l_clean = sanitize_inline(l, 32);
            if f_clean == l_clean {
                Some(f_clean)
            } else {
                Some(format!("{f_clean}–{l_clean}"))
            }
        }
        (Some(ts), None) | (None, Some(ts)) => Some(sanitize_inline(ts, 32)),
        (None, None) => None,
    }
}

fn append_time_range(out: &mut String, first: Option<&str>, last: Option<&str>) {
    if let Some(range) = format_time_range(first, last) {
        let _ = write!(out, " ({range})");
    }
}

fn clean_timestamp(ts: Option<&str>) -> Option<String> {
    ts.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn update_group_timestamps(group: &mut LogGroup, raw_ts: Option<&str>) {
    if let Some(ts) = clean_timestamp(raw_ts) {
        if group.first_timestamp.is_none() {
            group.first_timestamp = Some(ts.clone());
        }
        group.last_timestamp = Some(ts);
    }
}

fn build_group_key(entry: &LogEntry) -> LogGroupKey {
    LogGroupKey {
        level: entry.level,
        source: entry.source.clone(),
        pattern: normalize_log_message(&entry.message),
        location: entry
            .location
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_log_message),
    }
}

fn build_normalize_regex(include_paths: bool) -> Regex {
    let mut pattern = String::from(concat!(
        r"(?P<redacted><REDACTED(?::[a-z0-9_]+)?>)",
        r"|(?P<ts>\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b|\b\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b|\b\d{4}-\d{2}-\d{2}\b)",
        r"|(?P<uuid>\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b)",
    ));
    if include_paths {
        pattern.push_str(concat!(
            r#"|(?P<winpath>\b[A-Za-z]:[/\\][^\s'"`()\[\]{}<>,;]+|\\\\[^\s'"`()\[\]{}<>,;]+)"#,
            r#"|(?P<sep_unix>^|[\s'"(\[{=:,;])(?P<unixpath>\.\.?[/\\][^\s'"`()\[\]{}<>,;]+|/(?:tmp|var|home|Users|etc|opt|usr|proc|sys|mnt|root|Volumes|private)/[^\s'"`()\[\]{}<>,;]*|/[^\s'"`()\[\]{}<>,;]+/[^\s'"`()\[\]{}<>,;]+\.[A-Za-z][A-Za-z0-9]{0,7})"#,
        ));
    }
    pattern.push_str(concat!(
        r"|(?P<ip>\b(?:\d{1,3}\.){3}\d{1,3}\b)",
        r"|(?P<hex>\b0[xX][0-9a-fA-F]+\b)",
        r"|(?P<tok>\b[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*\b)",
    ));
    Regex::new(&pattern).expect("valid log normalization regex")
}

/// Combined single-pass tokenizer normalizing variable timestamps, UUIDs,
/// filesystem paths, IPv4 addresses, hex/alphanumeric IDs, and numbers while
/// leaving `<REDACTED...>` sentinels and static prose untouched.
static NORMALIZE_RE: LazyLock<Regex> = LazyLock::new(|| build_normalize_regex(true));

/// Non-path variant used when a dotted route segment (e.g. `/api/123/v1.beta/users`)
/// matched `unixpath` before a trailing `/` and must still normalize inner tokens.
static NON_PATH_NORMALIZE_RE: LazyLock<Regex> = LazyLock::new(|| build_normalize_regex(false));

const KNOWN_UNIT_SUFFIXES: &[&str] = &[
    "ms", "us", "ns", "s", "m", "h", "d", "b", "kb", "mb", "gb", "tb", "kib", "mib", "gib", "px",
    "em", "rem", "vh", "vw", "deg", "fps", "hz", "khz", "mhz", "ghz",
];

const STATIC_TECH_TOKENS: &[&str] = &[
    "v1", "v2", "v3", "v4", "v5", "v6", "utf8", "utf16", "utf32", "x86", "x64", "x8664", "arm64",
    "aarch64", "win32", "win64", "ipv4", "ipv6", "tcp4", "tcp6", "udp4", "udp6", "http1", "http2",
    "http3", "tls1", "tls12", "tls13", "sha1", "sha256", "sha512", "md5", "base64", "oauth2",
    "i32", "i64", "u32", "u64", "f32", "f64", "h1", "h2", "h3", "h4", "h5", "h6", "es5", "es6",
    "es2020", "es2022", "es2024", "ec2", "s3", "k8s",
];

/// Normalizes a log message into a grouping template by replacing numbers, IDs,
/// timestamps, IPv4 addresses, and filesystem paths with canonical placeholders.
#[must_use]
pub fn normalize_log_message(message: &str) -> String {
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    NORMALIZE_RE
        .replace_all(trimmed, |caps: &Captures<'_>| {
            if caps.name("winpath").is_some() {
                return "<path>".to_string();
            }
            if let Some(unix) = caps.name("unixpath") {
                let sep = caps.name("sep_unix").map_or("", |m| m.as_str());
                // Ensure `/api/123/v1.beta/users` isn't mistaken for an extension if followed by `/`.
                let after = &trimmed[unix.end()..];
                if after.starts_with('/') {
                    let sub = normalize_non_path_segment(unix.as_str());
                    return format!("{sep}{sub}");
                }
                return format!("{sep}<path>");
            }
            replace_non_path_captures(trimmed, caps)
        })
        .into_owned()
}

fn normalize_non_path_segment(seg: &str) -> String {
    NON_PATH_NORMALIZE_RE
        .replace_all(seg, |caps: &Captures<'_>| {
            replace_non_path_captures(seg, caps)
        })
        .into_owned()
}

fn replace_non_path_captures(full: &str, caps: &Captures<'_>) -> String {
    if let Some(m) = caps.name("redacted") {
        return m.as_str().to_string();
    }
    if caps.name("ts").is_some() {
        return "<ts>".to_string();
    }
    if caps.name("uuid").is_some() || caps.name("hex").is_some() {
        return "<id>".to_string();
    }
    if caps.name("ip").is_some() {
        return "<ip>".to_string();
    }
    if let Some(m) = caps.name("tok") {
        return classify_token(full, m.start(), m.end(), m.as_str());
    }
    caps[0].to_string()
}

fn classify_token(full: &str, start: usize, end: usize, tok: &str) -> String {
    if tok.bytes().all(|b| b.is_ascii_digit()) {
        if tok.len() <= 5 && is_status_context(full, start) {
            return tok.to_string();
        }
        if is_route_id_context(full, start, end) {
            return "<id>".to_string();
        }
        return "<num>".to_string();
    }

    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    if !has_digit {
        return tok.to_string();
    }

    // Preserve static technical identifiers like `v1`, `utf-8`, `sha256`, `http2`.
    let compact: String = tok
        .bytes()
        .filter(|b| *b != b'-' && *b != b'_')
        .map(|b| (b as char).to_ascii_lowercase())
        .collect();
    if STATIC_TECH_TOKENS.contains(&compact.as_str()) {
        return tok.to_string();
    }

    // Split leading digits + known unit suffix (e.g., `1000ms` -> `<num>ms`).
    let digit_prefix_len = tok.bytes().take_while(u8::is_ascii_digit).count();
    if digit_prefix_len > 0 && digit_prefix_len < tok.len() {
        let suffix = &tok[digit_prefix_len..];
        let suffix_lower = suffix.to_ascii_lowercase();
        if KNOWN_UNIT_SUFFIXES.contains(&suffix_lower.as_str()) {
            return format!("<num>{suffix}");
        }
    }

    // Mixed alphanumeric tokens containing digits (e.g. `usr_123`, `ORD-99`, `a1b2c3d4`)
    // act as variable identifiers.
    "<id>".to_string()
}

/// Matches text that ends right where a status or error code starts.
static STATUS_CONTEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)(?:\b(?:status|code|http|errno|returned|responded(?: with)?)(?:["'\s:=(#]|\bis\b|\bwas\b|\bcode\b)*"#,
        r#"|\bhttp/(?:\d\.)?|\bhttp/\d(?:\.\d)?"?\s+"#,
        r#"|(?-i:\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS))\s+(?:/|https?://)\S*[\s"\->]+)$"#,
    ))
    .expect("valid status context regex")
});

/// Returns `true` for a number that says what happened (`status 500`, `exit code 1`,
/// `GET /x 404`). Lines that differ in one must not be collapsed into each other.
fn is_status_context(full: &str, start: usize) -> bool {
    const WINDOW: usize = 256;
    let mut from = start.saturating_sub(WINDOW);
    while !full.is_char_boundary(from) {
        from += 1;
    }
    STATUS_CONTEXT_RE.is_match(&full[from..start])
}

/// Returns `true` when a pure-digit token sits in a URL/route path segment
/// following an alphabetic segment (e.g., `/api/user/123` or `/orders/99`),
/// while distinguishing numeric fractions such as `1/3`.
fn is_route_id_context(full: &str, start: usize, _end: usize) -> bool {
    let before = &full[..start];
    if let Some(without_slash) = before.strip_suffix('/') {
        let prev_seg = without_slash
            .rsplit(|c: char| c == '/' || c.is_whitespace() || matches!(c, '\'' | '"' | '(' | '='))
            .next()
            .unwrap_or("");
        return !prev_seg.is_empty() && prev_seg.bytes().any(|b| b.is_ascii_alphabetic());
    }
    false
}
