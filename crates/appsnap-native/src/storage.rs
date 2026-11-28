//! Bounded, strictly read-only app storage directory & SQLite schema/row-count
//! scanner (`[storage]`).
//!
//! Never follows symlinks, never mutates files or SQLite WAL/SHM sidecars, and
//! enforces ADR-006 denylist checks on every root and visited path.

use std::fs;
use std::path::{Path, PathBuf};

use appsnap_core::denylist::{check_path, is_denied_path};
use appsnap_core::{CollectorError, MAX_STORAGE_ITEMS, StorageItem, StorageKind};
use chrono::{DateTime, SecondsFormat, Utc};

/// Maximum recursion depth when scanning a storage directory.
pub const MAX_STORAGE_DEPTH: usize = 6;
/// Maximum total filesystem entries inspected across a scan.
pub const MAX_SCANNED_FILES: usize = 1_000;

/// Scans `dirs` strictly read-only, inspecting SQLite databases for table names
/// and row counts and summarizing regular files.
///
/// Refuses any ADR-006 protected path with `CollectorError::DeniedTarget`.
/// Returns `(items, total_found, truncated)`.
pub fn scan_storage_dirs(
    dirs: &[PathBuf],
    max_items: usize,
) -> Result<(Vec<StorageItem>, usize, bool), CollectorError> {
    for dir in dirs {
        check_path(dir)?;
    }

    let cap = max_items.min(MAX_STORAGE_ITEMS);
    let mut items = Vec::new();
    let mut total_found = 0usize;
    let mut files_visited = 0usize;
    let mut truncated = false;

    for root in dirs {
        if !root.exists() {
            continue;
        }
        let meta = fs::symlink_metadata(root)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_file() {
            if let Some(item) = inspect_single_file(root, root, None)? {
                total_found += 1;
                if items.len() < cap {
                    items.push(item);
                } else {
                    truncated = true;
                }
            }
            continue;
        }

        let root_label = root
            .file_name()
            .and_then(|s| s.to_str())
            .map(ToOwned::to_owned);

        walk_dir_readonly(
            root,
            root,
            root_label.as_deref(),
            0,
            cap,
            &mut files_visited,
            &mut total_found,
            &mut truncated,
            &mut items,
        )?;
    }

    items.sort_by(|a, b| {
        (a.kind, &a.scope, &a.key, &a.value).cmp(&(b.kind, &b.scope, &b.key, &b.value))
    });

    let effective_total = total_found.max(items.len());
    Ok((items, effective_total, truncated))
}

#[allow(clippy::too_many_arguments)]
fn walk_dir_readonly(
    root: &Path,
    current: &Path,
    root_label: Option<&str>,
    depth: usize,
    cap: usize,
    files_visited: &mut usize,
    total_found: &mut usize,
    truncated: &mut bool,
    out: &mut Vec<StorageItem>,
) -> Result<(), CollectorError> {
    if depth > MAX_STORAGE_DEPTH {
        *truncated = true;
        return Ok(());
    }

    let mut entries: Vec<PathBuf> = match fs::read_dir(current) {
        Ok(rd) => rd.filter_map(|e| e.ok().map(|de| de.path())).collect(),
        Err(_) => return Ok(()),
    };
    entries.sort();

    for path in entries {
        if *files_visited >= MAX_SCANNED_FILES {
            *truncated = true;
            return Ok(());
        }
        let rendered = path.to_string_lossy();
        if is_denied_path(&rendered) {
            continue;
        }

        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }

        if meta.is_dir() {
            if depth < MAX_STORAGE_DEPTH {
                walk_dir_readonly(
                    root,
                    &path,
                    root_label,
                    depth + 1,
                    cap,
                    files_visited,
                    total_found,
                    truncated,
                    out,
                )?;
            } else {
                *truncated = true;
            }
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        *files_visited += 1;
        if let Some(item) = inspect_single_file(root, &path, root_label)? {
            *total_found += 1;
            if out.len() < cap {
                out.push(item);
            } else {
                *truncated = true;
            }
        }
    }

    Ok(())
}

fn inspect_single_file(
    root: &Path,
    path: &Path,
    root_label: Option<&str>,
) -> Result<Option<StorageItem>, CollectorError> {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();
    let lower_name = file_name.to_ascii_lowercase();

    // Skip SQLite journal/WAL/SHM sidecars as standalone items (WAL is inspected
    // alongside its main database file).
    if lower_name.ends_with("-wal")
        || lower_name.ends_with("-shm")
        || lower_name.ends_with("-journal")
    {
        return Ok(None);
    }

    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");
    let key = if rel.is_empty() {
        file_name.to_string()
    } else {
        rel
    };

    let meta = fs::symlink_metadata(path)?;
    let size = meta.len();

    let looks_sqlite_ext = matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("db" | "sqlite" | "sqlite3" | "sdb")
    );

    if (looks_sqlite_ext || size >= 100) && crate::sqlite::is_sqlite_file(path) {
        match crate::sqlite::inspect_sqlite_readonly(path) {
            Ok(summary) => {
                let value = if summary.tables.is_empty() {
                    "(0 tables)".to_string()
                } else {
                    summary
                        .tables
                        .iter()
                        .map(|t| format!("{}({})", t.name, t.row_count))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let mut flags = vec![format_size(summary.file_size)];
                if summary.wal_applied {
                    flags.push("wal".to_string());
                }
                if summary.truncated {
                    flags.push("truncated".to_string());
                }
                return Ok(Some(StorageItem {
                    kind: StorageKind::SqliteTable,
                    scope: root_label.map(ToOwned::to_owned),
                    key,
                    value,
                    flags,
                }));
            }
            Err(_) => {
                // Fall back to reporting as a regular file if the DB is corrupt/encrypted.
            }
        }
    }

    let mut value = format_size(size);
    if let Ok(modified) = meta.modified() {
        let dt: DateTime<Utc> = modified.into();
        value.push_str(", mtime=");
        value.push_str(&dt.to_rfc3339_opts(SecondsFormat::Secs, true));
    }

    Ok(Some(StorageItem {
        kind: StorageKind::File,
        scope: root_label.map(ToOwned::to_owned),
        key,
        value,
        flags: Vec::new(),
    }))
}

fn format_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= MB {
        format!("{:.1}MB", bytes as f64 / MB)
    } else if bytes as f64 >= KB {
        format!("{:.1}KB", bytes as f64 / KB)
    } else {
        format!("{bytes}B")
    }
}
