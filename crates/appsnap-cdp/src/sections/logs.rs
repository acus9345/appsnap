//! CDP `[logs]` section collector: `Runtime.consoleAPICalled`, `Log.entryAdded`,
//! and `Runtime.exceptionThrown`.

use appsnap_core::{LogEntry, LogLevel, MAX_LOG_ENTRIES, Snapshot};
use chrono::DateTime;
use serde_json::Value;

use crate::client::CdpEvent;

/// Parses CDP console/log/exception events into [`LogEntry`] values without
/// requiring a full [`Snapshot`].
pub(crate) fn parse_log_events(events: &[CdpEvent]) -> Vec<LogEntry> {
    let mut parsed = Vec::new();
    for event in events {
        match event.method.as_str() {
            "Runtime.consoleAPICalled" => {
                if let Some(entry) = parse_console_event(&event.params) {
                    parsed.push(entry);
                }
            }
            "Log.entryAdded" => {
                if let Some(entry) = parse_log_entry_event(&event.params) {
                    parsed.push(entry);
                }
            }
            "Runtime.exceptionThrown" => {
                if let Some(entry) = parse_exception_event(&event.params) {
                    parsed.push(entry);
                }
            }
            _ => {}
        }
    }
    parsed
}

/// Converts collected CDP log/console/exception events into `out.logs`, enforcing
/// `MAX_LOG_ENTRIES` while retaining the newest entries.
pub(crate) fn collect_logs(events: &[CdpEvent], out: &mut Snapshot) {
    let parsed = parse_log_events(events);

    if parsed.is_empty() {
        return;
    }

    let prev_total = out.logs.effective_total();
    let new_total = prev_total.saturating_add(parsed.len());
    out.logs.entries.extend(parsed);

    if out.logs.entries.len() > MAX_LOG_ENTRIES {
        let drop_count = out.logs.entries.len() - MAX_LOG_ENTRIES;
        out.logs.entries.drain(..drop_count);
        out.logs.total_count = Some(new_total);
        out.logs.truncated = true;
    } else if out.logs.truncated {
        out.logs.total_count = Some(new_total);
    }
}

fn parse_console_event(params: &Value) -> Option<LogEntry> {
    let call_type = params
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("log")
        .to_ascii_lowercase();

    let level = match call_type.as_str() {
        "error" | "assert" => LogLevel::Error,
        "warning" => LogLevel::Warn,
        "debug" | "trace" => LogLevel::Debug,
        _ => LogLevel::Info,
    };

    let message = params
        .get("args")
        .and_then(Value::as_array)
        .map(|args| {
            args.iter()
                .map(format_remote_object)
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();

    if message.is_empty() {
        return None;
    }

    let timestamp = params.get("timestamp").and_then(format_cdp_timestamp);
    let location = extract_stack_location(params.get("stackTrace"));

    Some(LogEntry {
        timestamp,
        level,
        source: "console".to_string(),
        message,
        location,
    })
}

fn parse_log_entry_event(params: &Value) -> Option<LogEntry> {
    let entry = params.get("entry").unwrap_or(params);
    let text = entry.get("text").and_then(Value::as_str)?.trim();
    if text.is_empty() {
        return None;
    }

    let level_str = entry
        .get("level")
        .and_then(Value::as_str)
        .unwrap_or("info")
        .to_ascii_lowercase();
    let level = match level_str.as_str() {
        "error" => LogLevel::Error,
        "warning" => LogLevel::Warn,
        "verbose" | "debug" => LogLevel::Debug,
        _ => LogLevel::Info,
    };

    let source = entry
        .get("source")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("log")
        .to_string();

    let timestamp = entry.get("timestamp").and_then(format_cdp_timestamp);
    let location = format_url_line(
        entry.get("url").and_then(Value::as_str),
        entry.get("lineNumber").and_then(Value::as_u64),
        None,
    )
    .or_else(|| extract_stack_location(entry.get("stackTrace")));

    Some(LogEntry {
        timestamp,
        level,
        source,
        message: text.to_string(),
        location,
    })
}

fn parse_exception_event(params: &Value) -> Option<LogEntry> {
    let details = params.get("exceptionDetails")?;
    let exc_desc = details
        .pointer("/exception/description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let exc_val = details
        .pointer("/exception/value")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let text = details
        .get("text")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let message = match (text, exc_desc.or(exc_val)) {
        (Some(t), Some(d)) if d.contains(t) => d.to_string(),
        (Some(t), Some(d)) if t.eq_ignore_ascii_case("uncaught") => format!("Uncaught {d}"),
        (Some(t), Some(d)) => format!("{t}: {d}"),
        (None, Some(d)) => d.to_string(),
        (Some(t), None) => t.to_string(),
        (None, None) => return None,
    };

    let timestamp = params.get("timestamp").and_then(format_cdp_timestamp);
    let location = format_url_line(
        details.get("url").and_then(Value::as_str),
        details.get("lineNumber").and_then(Value::as_u64),
        details.get("columnNumber").and_then(Value::as_u64),
    )
    .or_else(|| extract_stack_location(details.get("stackTrace")));

    Some(LogEntry {
        timestamp,
        level: LogLevel::Error,
        source: "pageerror".to_string(),
        message,
        location,
    })
}

fn format_remote_object(obj: &Value) -> String {
    if let Some(val) = obj.get("value") {
        return match val {
            Value::String(s) => s.clone(),
            Value::Null => "null".to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Number(n) => n.to_string(),
            other => other.to_string(),
        };
    }
    if let Some(unser) = obj.get("unserializableValue").and_then(Value::as_str) {
        return unser.to_string();
    }
    if let Some(desc) = obj.get("description").and_then(Value::as_str) {
        return desc.to_string();
    }
    if let Some(cls) = obj.get("className").and_then(Value::as_str) {
        return cls.to_string();
    }
    obj.get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn extract_stack_location(stack: Option<&Value>) -> Option<String> {
    let frame = stack?.get("callFrames")?.as_array()?.first()?;
    format_url_line(
        frame.get("url").and_then(Value::as_str),
        frame.get("lineNumber").and_then(Value::as_u64),
        frame.get("columnNumber").and_then(Value::as_u64),
    )
}

fn format_url_line(url: Option<&str>, line: Option<u64>, col: Option<u64>) -> Option<String> {
    let url = url?.trim();
    if url.is_empty() {
        return None;
    }
    match (line, col) {
        (Some(l), Some(c)) => Some(format!("{url}:{}:{}", l + 1, c + 1)),
        (Some(l), None) => Some(format!("{url}:{}", l + 1)),
        _ => Some(url.to_string()),
    }
}

/// Formats a CDP numeric timestamp (epoch milliseconds or epoch seconds) as
/// `HH:MM:SS.mmm` UTC.
pub(crate) fn format_cdp_timestamp(val: &Value) -> Option<String> {
    let num = val.as_f64()?;
    if !num.is_finite() || num <= 0.0 {
        return None;
    }
    // CDP Runtime/Log timestamps are epoch milliseconds (~1.7e12), while some
    // emitters send epoch seconds (~1.7e9).
    let millis = if num < 100_000_000_000.0 {
        (num * 1000.0).round() as i64
    } else {
        num.round() as i64
    };
    let dt = DateTime::from_timestamp_millis(millis)?;
    Some(dt.format("%H:%M:%S%.3f").to_string())
}
