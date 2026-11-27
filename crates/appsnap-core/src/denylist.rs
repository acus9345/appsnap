//! Hard-coded, non-overridable ADR-006 denylist.
//!
//! Refuses inspection of `sing-box.exe`, `singbox-watch.exe`, `proxy-tray.exe`,
//! and paths under `Tools\sing-box` or `Tools\singbox-watch`.

use std::path::Path;

use crate::collector::CollectorError;
use crate::model::{TargetDescriptor, TargetMeta};

const DENIED_PROCESS_STEMS: &[&str] = &["sing-box", "singbox-watch", "proxy-tray"];
const DENIED_PATH_PAIRS: &[(&str, &str)] = &[
    ("tools", "sing-box"),
    ("tools", "singbox-watch"),
];

/// Returns `true` if `name` matches an ADR-006 denied process name (with or
/// without `.exe`, bare name or full path, case-insensitive).
#[must_use]
pub fn is_denied_process_name(name: &str) -> bool {
    let trimmed = name.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return false;
    }
    let basename = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let stem = basename.strip_suffix(".exe").unwrap_or(&basename);
    DENIED_PROCESS_STEMS.contains(&stem)
}

/// Returns `true` if `path` points to a denied executable or lies inside
/// `Tools\sing-box` or `Tools\singbox-watch` (case-insensitive, `/` or `\`).
#[must_use]
pub fn is_denied_path(path: &str) -> bool {
    let trimmed = path.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return false;
    }
    let normalized = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix("//?/"))
        .unwrap_or(trimmed)
        .replace('\\', "/");

    let segments: Vec<String> = normalized
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    if let Some(last) = segments.last() {
        let stem = last.strip_suffix(".exe").unwrap_or(last);
        if DENIED_PROCESS_STEMS.contains(&stem) {
            return true;
        }
    }

    for window in segments.windows(2) {
        for &(parent, child) in DENIED_PATH_PAIRS {
            if window[0] == parent && window[1] == child {
                return true;
            }
        }
    }

    false
}

/// Returns `true` if arbitrary text (e.g. a command line, window title, or
/// target descriptor detail) references a denied executable or path.
#[must_use]
pub fn is_denied_text(text: &str) -> bool {
    if is_denied_process_name(text) || is_denied_path(text) {
        return true;
    }
    let lower = text.to_ascii_lowercase().replace('\\', "/");
    for token in lower.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']')
    }) {
        if token.is_empty() {
            continue;
        }
        if is_denied_process_name(token) || is_denied_path(token) {
            return true;
        }
    }
    for &(parent, child) in DENIED_PATH_PAIRS {
        let needle = format!("{parent}/{child}");
        if contains_path_phrase(&lower, &needle) {
            return true;
        }
    }
    false
}

fn contains_path_phrase(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let before_ok = abs == 0
            || matches!(
                haystack.as_bytes()[abs - 1],
                b'/' | b'\\' | b' ' | b'\t' | b'"' | b'\'' | b'=' | b':'
            );
        let after = abs + needle.len();
        let after_ok = after == haystack.len()
            || matches!(
                haystack.as_bytes()[after],
                b'/' | b'\\' | b' ' | b'\t' | b'"' | b'\'' | b',' | b';' | b')'
            );
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

/// Checks an optional process name and executable path against ADR-006.
pub fn check_process(name: Option<&str>, exe_path: Option<&str>) -> Result<(), CollectorError> {
    if let Some(n) = name {
        if is_denied_process_name(n) || is_denied_path(n) {
            return Err(CollectorError::DeniedTarget {
                target: n.to_string(),
                reason: "protected by ADR-006 proxy denylist".to_string(),
            });
        }
    }
    if let Some(p) = exe_path {
        if is_denied_path(p) {
            return Err(CollectorError::DeniedTarget {
                target: p.to_string(),
                reason: "path protected by ADR-006 proxy denylist".to_string(),
            });
        }
    }
    Ok(())
}

/// Checks a filesystem path (such as `--log` or `--storage-dir`) against ADR-006.
pub fn check_path(path: &Path) -> Result<(), CollectorError> {
    let rendered = path.to_string_lossy();
    if is_denied_path(&rendered) {
        return Err(CollectorError::DeniedTarget {
            target: rendered.into_owned(),
            reason: "path protected by ADR-006 proxy denylist".to_string(),
        });
    }
    Ok(())
}

/// Checks all identifying fields of `TargetMeta` against ADR-006.
pub fn check_target_meta(meta: &TargetMeta) -> Result<(), CollectorError> {
    check_process(Some(&meta.label), meta.exe.as_deref())?;
    if is_denied_text(&meta.label) {
        return Err(CollectorError::DeniedTarget {
            target: meta.label.clone(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        });
    }
    if let Some(title) = meta.title.as_deref() {
        if is_denied_text(title) {
            return Err(CollectorError::DeniedTarget {
                target: title.to_string(),
                reason: "protected by ADR-006 proxy denylist".to_string(),
            });
        }
    }
    for value in meta.extra.values() {
        if is_denied_text(value) {
            return Err(CollectorError::DeniedTarget {
                target: value.clone(),
                reason: "metadata protected by ADR-006 proxy denylist".to_string(),
            });
        }
    }
    Ok(())
}

/// Checks a discovered `TargetDescriptor` against ADR-006.
pub fn check_target_descriptor(desc: &TargetDescriptor) -> Result<(), CollectorError> {
    if is_denied_descriptor(desc) {
        return Err(CollectorError::DeniedTarget {
            target: if desc.title.is_empty() {
                desc.detail.clone()
            } else {
                desc.title.clone()
            },
            reason: "protected by ADR-006 proxy denylist".to_string(),
        });
    }
    Ok(())
}

/// Returns `true` if a `TargetDescriptor` must be excluded from discovery.
#[must_use]
pub fn is_denied_descriptor(desc: &TargetDescriptor) -> bool {
    is_denied_text(&desc.title) || is_denied_text(&desc.detail) || is_denied_text(&desc.id)
}

/// Filters ADR-006 denied targets out of a target discovery list.
#[must_use]
pub fn filter_targets(targets: Vec<TargetDescriptor>) -> Vec<TargetDescriptor> {
    targets
        .into_iter()
        .filter(|desc| !is_denied_descriptor(desc))
        .collect()
}
