//! Collapses repeated log lines for text output.
//!
//! Identical lines always share one output line. Lines that differ only in
//! numbers, IDs, timestamps or IP addresses share one when there are at least
//! [`MIN_VARIANTS`] of them, so a handful of different lines is never hidden.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::model::{LogEntry, LogLevel};
use crate::render::{format_log_entry, sanitize_inline};

/// Different messages needed before near-identical lines are collapsed.
const MIN_VARIANTS: usize = 5;

/// Longer patterns are left out of the output line; the example says enough.
const MAX_PATTERN_CHARS: usize = 80;

/// One output line's worth of log entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogGroup {
    /// Number of entries in the group (`>= 1`).
    pub count: usize,
    /// Index of the newest entry in the slice passed to [`group_log_entries`].
    pub newest: usize,
    /// Earliest timestamp, if any entry has one.
    pub first_timestamp: Option<String>,
    /// Latest timestamp, if any entry has one.
    pub last_timestamp: Option<String>,
    /// What near-identical messages have in common; `None` when all entries are identical.
    pub pattern: Option<String>,
}

impl LogGroup {
    fn new(index: usize, entry: &LogEntry) -> Self {
        let timestamp = entry
            .timestamp
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        Self {
            count: 1,
            newest: index,
            first_timestamp: timestamp.clone(),
            last_timestamp: timestamp,
            pattern: None,
        }
    }

    fn merge(&mut self, other: Self) {
        self.count += other.count;
        self.newest = self.newest.max(other.newest);
        for ts in [other.first_timestamp, other.last_timestamp]
            .into_iter()
            .flatten()
        {
            match &self.first_timestamp {
                Some(first) if !is_earlier(&ts, first) => {}
                _ => self.first_timestamp = Some(ts.clone()),
            }
            match &self.last_timestamp {
                Some(last) if is_earlier(&ts, last) => {}
                _ => self.last_timestamp = Some(ts),
            }
        }
    }
}

/// Compares timestamps written the same way. Others count as in order of arrival.
fn is_earlier(a: &str, b: &str) -> bool {
    let same_shape = a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .all(|(x, y)| x == y || (x.is_ascii_digit() && y.is_ascii_digit()));
    same_shape && a < b
}

/// Groups log entries, in order of first appearance.
#[must_use]
pub fn group_log_entries(entries: &[LogEntry]) -> Vec<LogGroup> {
    type Key<'a> = (LogLevel, &'a str, &'a str, Option<&'a str>);

    let mut identical: Vec<LogGroup> = Vec::new();
    let mut by_content: HashMap<Key<'_>, usize> = HashMap::new();
    for (i, entry) in entries.iter().enumerate() {
        let key = (
            entry.level,
            entry.source.as_str(),
            entry.message.as_str(),
            entry.location.as_deref(),
        );
        let group = LogGroup::new(i, entry);
        if let Some(&at) = by_content.get(&key) {
            identical[at].merge(group);
        } else {
            by_content.insert(key, identical.len());
            identical.push(group);
        }
    }

    let patterns: Vec<(LogLevel, &str, String, Option<String>)> = identical
        .iter()
        .map(|g| {
            let entry = &entries[g.newest];
            (
                entry.level,
                entry.source.as_str(),
                normalize_log_message(&entry.message),
                entry.location.as_deref().map(normalize_location),
            )
        })
        .collect();
    let mut variants: HashMap<_, usize> = HashMap::new();
    for pattern in &patterns {
        *variants.entry(pattern).or_default() += 1;
    }

    let mut groups: Vec<LogGroup> = Vec::new();
    let mut by_pattern: HashMap<_, usize> = HashMap::new();
    for (mut group, pattern) in identical.into_iter().zip(&patterns) {
        if variants[pattern] < MIN_VARIANTS {
            groups.push(group);
        } else if let Some(&at) = by_pattern.get(pattern) {
            let merged: &mut LogGroup = &mut groups[at];
            merged.merge(group);
        } else {
            by_pattern.insert(pattern, groups.len());
            group.pattern = Some(pattern.2.clone());
            groups.push(group);
        }
    }
    groups
}

/// Formats a group from `entries` as one compact line:
/// - a single entry looks like any other log line
/// - identical entries: `<LVL> ×<count> (<first>–<last>) [<source>] <message> (<location>)`
/// - near-identical ones: `... [<source>] <pattern> (latest: "<message>") (<location>)`
#[must_use]
pub fn format_log_group(group: &LogGroup, entries: &[LogEntry], max_val: usize) -> String {
    let entry = &entries[group.newest];
    if group.count <= 1 {
        return format_log_entry(entry, max_val);
    }

    let mut line = format!("{} ×{}", entry.level.short_tag(), group.count);
    if let (Some(first), Some(last)) = (&group.first_timestamp, &group.last_timestamp) {
        let (first, last) = (sanitize_inline(first, 32), sanitize_inline(last, 32));
        if first == last {
            let _ = write!(line, " ({first})");
        } else {
            let _ = write!(line, " ({first}–{last})");
        }
    }
    let _ = write!(line, " [{}] ", sanitize_inline(&entry.source, 32));

    let message = sanitize_inline(&entry.message, max_val);
    match &group.pattern {
        None => line.push_str(&message),
        Some(pattern) => {
            let pattern = sanitize_inline(pattern, max_val);
            if pattern.chars().count() <= MAX_PATTERN_CHARS {
                let _ = write!(line, "{pattern} (latest: \"{message}\")");
            } else {
                let _ = write!(line, "similar lines, latest: \"{message}\"");
            }
        }
    }
    if let Some(location) = entry.location.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(line, " ({})", sanitize_inline(location, 96));
    }
    line
}

/// A shorter line for a tight budget: only the count and the newest entry.
/// `None` for a single entry.
pub(crate) fn format_log_group_short(
    group: &LogGroup,
    entries: &[LogEntry],
    max_val: usize,
) -> Option<String> {
    (group.count > 1).then(|| {
        let entry = &entries[group.newest];
        format!("×{}", group.count)
            + if group.pattern.is_some() {
                " latest: "
            } else {
                " "
            }
            + &format_log_entry(entry, max_val)
    })
}

/// Finds everything that may vary between near-identical lines.
static VARIABLE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?P<redacted><REDACTED(?::[a-z0-9_]+)?>)",
        r"|(?P<ts>\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b|\b\d{2}:\d{2}:\d{2}(?:[.,]\d+)?Z?\b|\b\d{4}-\d{2}-\d{2}\b)",
        r"|(?P<uuid>\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b)",
        r"|(?P<ip>\b(?:\d{1,3}\.){3}\d{1,3}\b)",
        r"|(?P<token>\b[A-Za-z0-9]+(?:[_-][A-Za-z0-9]+)*\b)",
    ))
    .expect("valid log pattern regex")
});

/// Units a number may be attached to (`1500ms`).
const UNITS: &[&str] = &[
    "ms", "us", "ns", "s", "m", "h", "d", "b", "kb", "mb", "gb", "tb", "kib", "mib", "gib", "px",
    "em", "rem", "vh", "vw", "deg", "fps", "hz", "khz", "mhz", "ghz", "x",
];

/// Names that happen to contain a digit.
const NAMES: &[&str] = &[
    "v1", "v2", "v3", "v4", "v5", "v6", "utf8", "utf16", "utf32", "x86", "x64", "x8664", "arm64",
    "aarch64", "win32", "win64", "ipv4", "ipv6", "tcp4", "tcp6", "udp4", "udp6", "http1", "http2",
    "http3", "h1", "h2", "h3", "sha1", "sha256", "sha512", "md5", "base64", "oauth2", "i32", "i64",
    "u32", "u64", "f32", "f64", "es5", "es6", "ec2", "s3", "k8s", "e2e", "i18n", "l10n",
];

/// Replaces what varies between near-identical messages with `<num>`, `<id>`,
/// `<ts>` and `<ip>`. Words, file names, and status and error codes stay.
#[must_use]
pub fn normalize_log_message(message: &str) -> String {
    let message = message.trim();
    VARIABLE_RE
        .replace_all(message, |caps: &Captures<'_>| {
            if caps.name("ts").is_some() {
                "<ts>".to_string()
            } else if caps.name("uuid").is_some() {
                "<id>".to_string()
            } else if caps.name("ip").is_some() {
                "<ip>".to_string()
            } else if let Some(token) = caps.name("token") {
                normalize_token(
                    &message[..token.start()],
                    token.as_str(),
                    &message[token.end()..],
                )
            } else {
                caps[0].to_string()
            }
        })
        .into_owned()
}

/// Like [`normalize_log_message`], but keeps the `:line:column` at the end:
/// the same error in two places is two errors.
fn normalize_location(location: &str) -> String {
    let file = location.trim_end_matches(|c: char| c.is_ascii_digit() || c == ':');
    let position = &location[file.len()..];
    if position.starts_with(':') {
        format!("{}{position}", normalize_log_message(file))
    } else {
        normalize_log_message(location)
    }
}

fn normalize_token(before: &str, token: &str, after: &str) -> String {
    if !token.bytes().any(|b| b.is_ascii_digit()) || is_code(before, token, after) {
        return token.to_string();
    }
    // `utf-8`, `x86_64`
    let compact = token.replace(['_', '-'], "").to_ascii_lowercase();
    if NAMES.contains(&compact.as_str()) {
        return token.to_string();
    }
    let mut out = String::with_capacity(token.len());
    for part in token.split_inclusive(['_', '-']) {
        let word = part.trim_end_matches(['_', '-']);
        out.push_str(&normalize_word(word));
        out.push_str(&part[word.len()..]);
    }
    out
}

fn normalize_word(word: &str) -> String {
    let unit = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let lower = word.to_ascii_lowercase();
    if unit.len() == word.len() && !word.bytes().any(|b| b.is_ascii_digit())
        || NAMES.contains(&lower.as_str())
    {
        word.to_string()
    } else if unit.is_empty() {
        "<num>".to_string()
    } else if unit.len() < word.len() && UNITS.contains(&unit.to_ascii_lowercase().as_str()) {
        format!("<num>{unit}")
    } else {
        "<id>".to_string()
    }
}

/// Text that ends right where a status, exit or error code starts.
static CODE_CONTEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)(?:",
        // Also `statusCode`, `exit_code`, `http_status`.
        r"\b[a-z_]*(?:status|errno|code)|\bsqlstate",
        r"|\b(?:exit|signal|exited|returned|responded)",
        r"|状态码|狀態碼|错误码|錯誤碼|代码|代碼",
        r#")(?:["'\s:=(#\[-]|\b(?:of|is|was|with|code|status)\b)*$"#,
    ))
    .expect("valid code context regex")
});

/// The same for words that are only followed by a code now and then.
static MAYBE_CODE_CONTEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:\b(?:error|err|failed|response|upstream|http(?:/\d(?:\.\d)?)?)|错误|錯誤)["'\s:=(#\[/-]*$"#,
    )
    .expect("valid code context regex")
});

/// A file name, and possibly a line number, in front of a position.
static POSITION_CONTEXT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9_]\.[A-Za-z]{1,5}:(?:\d+:)?$").expect("valid position context regex")
});

/// `E404`, `ORA-00942`, `TS2304`.
static NAMED_CODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z]{1,6}-?\d{3,5}$").expect("valid named code regex"));

/// Does this token say what happened (`status 500`, `exit code 1`, `GET /x 404`)?
/// Lines that differ in one are never near-identical.
fn is_code(before: &str, token: &str, after: &str) -> bool {
    let mut from = before.len().saturating_sub(64);
    while !before.is_char_boundary(from) {
        from += 1;
    }
    let context = &before[from..];

    let is_number = token.bytes().all(|b| b.is_ascii_digit());
    let is_hex = token.len() > 2 && token[..2].eq_ignore_ascii_case("0x");
    if (is_number && token.len() <= 10 || is_hex) && CODE_CONTEXT_RE.is_match(context) {
        return true;
    }
    // The version in `HTTP/1.1`.
    if context.ends_with("HTTP/") || context.ends_with("HTTP/1.") {
        return true;
    }
    // The line and column in `cart.js:10:5`.
    if is_number && POSITION_CONTEXT_RE.is_match(context) {
        return true;
    }
    if NAMED_CODE_RE.is_match(token) {
        return after.starts_with(':')
            || CODE_CONTEXT_RE.is_match(context)
            || MAYBE_CODE_CONTEXT_RE.is_match(context);
    }
    let is_http_status =
        is_number && token.len() == 3 && (b'1'..=b'5').contains(&token.as_bytes()[0]);
    is_http_status
        && (MAYBE_CODE_CONTEXT_RE.is_match(context)
            || follows_request(before)
            || (context.trim_end().ends_with('|') && after.trim_start().starts_with('|')))
}

/// Does the text end with a request line (`GET /x`, `"GET /x HTTP/1.1"`, `GET /x ->`)?
fn follows_request(before: &str) -> bool {
    const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
    let line = before.trim_end_matches(|c: char| c.is_whitespace() || "\"'->=".contains(c));
    if line.len() == before.len() {
        return false;
    }
    let mut words = line.split_whitespace().rev();
    let mut target = words.next().unwrap_or_default();
    if target.starts_with("HTTP/") {
        target = words.next().unwrap_or_default();
    }
    let method = words
        .next()
        .unwrap_or_default()
        .trim_start_matches(['"', '\'', '[', '(']);
    (target.starts_with('/') || target.starts_with("http")) && METHODS.contains(&method)
}
