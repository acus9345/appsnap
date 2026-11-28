//! Hard-coded, non-overridable ADR-006 denylist.
//!
//! Refuses inspection of `sing-box.exe`, `singbox-watch.exe`, `proxy-tray.exe`,
//! and paths under `Tools\sing-box` or `Tools\singbox-watch`.

use std::path::Path;

use crate::collector::CollectorError;
use crate::model::{TargetDescriptor, TargetMeta};

const DENIED_PROCESS_STEMS: &[&str] = &["sing-box", "singbox-watch", "proxy-tray"];
const DENIED_TASK_NAMES: &[&str] = &["sing-box-tun", "singbox-apps-keepalive"];
const DENIED_PATH_PAIRS: &[(&str, &str)] = &[("tools", "sing-box"), ("tools", "singbox-watch")];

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
    let segments = normalize_lexical_segments(path);
    if segments.is_empty() {
        return false;
    }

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

fn normalize_lexical_segments(path: &str) -> Vec<String> {
    let trimmed = path.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return Vec::new();
    }
    let normalized = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix("//?/"))
        .unwrap_or(trimmed)
        .replace('\\', "/");

    let mut segments: Vec<String> = Vec::new();
    for raw in normalized.split('/') {
        if raw.is_empty() || raw == "." {
            continue;
        }
        let lower = raw.to_ascii_lowercase();
        if lower == ".." {
            let can_pop = segments.last().is_some_and(|top| {
                top != ".."
                    && !(top.len() == 2
                        && top.as_bytes()[0].is_ascii_alphabetic()
                        && top.as_bytes()[1] == b':')
            });
            if can_pop {
                segments.pop();
            } else if segments.is_empty() || segments.last().is_some_and(|top| top == "..") {
                segments.push(lower);
            }
            continue;
        }
        segments.push(lower);
    }
    segments
}

/// Returns `true` if arbitrary text (e.g. a command line, window title, or
/// target descriptor detail) references a denied executable, path, or task.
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
        let task_base = token.rsplit('/').next().unwrap_or(token);
        if DENIED_TASK_NAMES.contains(&task_base) {
            return true;
        }
    }
    for &(parent, child) in DENIED_PATH_PAIRS {
        let needle = format!("{parent}/{child}");
        if contains_path_phrase(&lower, &needle) {
            return true;
        }
    }
    for &task in DENIED_TASK_NAMES {
        if contains_path_phrase(&lower, task) {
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
        start = abs + needle.len();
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
        let path = Path::new(p);
        if path.is_absolute() {
            if let Some(resolved) = canonicalize_or_ancestor(&normalize_pathbuf(path)) {
                let rendered = resolved.to_string_lossy();
                if is_denied_path(&rendered) {
                    return Err(CollectorError::DeniedTarget {
                        target: p.to_string(),
                        reason: "path protected by ADR-006 proxy denylist".to_string(),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Checks a filesystem path (such as `--log` or `--storage-dir`) against ADR-006.
///
/// Relative paths are resolved against the current working directory and
/// canonicalized (or resolved via their longest existing ancestor) so `.`, `..`,
/// symlinks, and NTFS junctions cannot bypass the denylist.
pub fn check_path(path: &Path) -> Result<(), CollectorError> {
    let rendered = path.to_string_lossy();
    if is_denied_path(&rendered) {
        return Err(CollectorError::DeniedTarget {
            target: rendered.into_owned(),
            reason: "path protected by ADR-006 proxy denylist".to_string(),
        });
    }

    let abs_path = if path.is_relative() {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => path.to_path_buf(),
        }
    } else {
        path.to_path_buf()
    };
    let lexical_abs = normalize_pathbuf(&abs_path);
    if is_denied_path(&lexical_abs.to_string_lossy()) {
        return Err(CollectorError::DeniedTarget {
            target: rendered.into_owned(),
            reason: "path protected by ADR-006 proxy denylist".to_string(),
        });
    }

    if let Some(resolved) = canonicalize_or_ancestor(&lexical_abs) {
        if is_denied_path(&resolved.to_string_lossy()) {
            return Err(CollectorError::DeniedTarget {
                target: rendered.into_owned(),
                reason: "path protected by ADR-006 proxy denylist".to_string(),
            });
        }
    }

    if let Ok(link_target) = std::fs::read_link(&lexical_abs) {
        let joined = if link_target.is_relative() {
            match lexical_abs.parent() {
                Some(p) => p.join(&link_target),
                None => link_target,
            }
        } else {
            link_target
        };
        let norm_target = normalize_pathbuf(&joined);
        if is_denied_path(&norm_target.to_string_lossy()) {
            return Err(CollectorError::DeniedTarget {
                target: rendered.into_owned(),
                reason: "symlink target protected by ADR-006 proxy denylist".to_string(),
            });
        }
    }

    Ok(())
}

fn normalize_pathbuf(path: &Path) -> std::path::PathBuf {
    use std::path::Component;
    let mut out = std::path::PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.push(comp);
                }
            }
            _ => out.push(comp),
        }
    }
    out
}

fn canonicalize_or_ancestor(path: &Path) -> Option<std::path::PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return Some(canon);
    }
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path;
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let parent = cur.parent()?;
        if let Ok(canon_parent) = std::fs::canonicalize(parent) {
            let mut resolved = canon_parent;
            for seg in tail.into_iter().rev() {
                resolved.push(seg);
            }
            return Some(resolved);
        }
        cur = parent;
    }
    None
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
