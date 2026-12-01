//! Local `~/.appsnap` snapshot store, history index, atomic writes, and GC.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::model::{MAX_FRAME_BYTES, Snapshot, TargetKind, slugify};

/// Default snapshot retention age in days.
pub const DEFAULT_GC_MAX_AGE_DAYS: u64 = 7;
/// Default snapshot storage cap in bytes (200 MiB).
pub const DEFAULT_GC_MAX_BYTES: u64 = 200 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Clock abstraction enabling deterministic timestamps and GC tests.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// Real UTC wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Fixed deterministic clock for unit and integration tests.
#[derive(Debug, Clone, Copy)]
pub struct FixedClock(pub DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

/// Retention thresholds for [`SnapshotStore::gc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcPolicy {
    pub max_age_days: u64,
    pub max_bytes: u64,
}

impl Default for GcPolicy {
    fn default() -> Self {
        Self {
            max_age_days: DEFAULT_GC_MAX_AGE_DAYS,
            max_bytes: DEFAULT_GC_MAX_BYTES,
        }
    }
}

/// Summary returned by [`SnapshotStore::gc`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GcReport {
    pub removed_snapshots: usize,
    pub removed_files: usize,
    pub freed_bytes: u64,
    pub remaining_snapshots: usize,
    pub remaining_bytes: u64,
}

/// Metadata returned when saving a snapshot pair (`.json` + `.txt`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSnapshot {
    pub id: String,
    pub slug: String,
    pub captured_at: DateTime<Utc>,
    pub json_path: PathBuf,
    pub txt_path: PathBuf,
    pub target_label: String,
    pub target_kind: TargetKind,
    pub size_bytes: u64,
}

/// Entry returned by [`SnapshotStore::list_history`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    pub slug: String,
    pub captured_at: DateTime<Utc>,
    pub json_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub txt_path: Option<PathBuf>,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<TargetKind>,
}

/// Errors produced by [`SnapshotStore`].
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("unable to determine user home directory for ~/.appsnap")]
    NoHomeDir,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization/deserialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid snapshot path: {0}")]
    InvalidPath(String),
}

/// File-backed snapshot store rooted at `~/.appsnap` (or an injected directory).
pub struct SnapshotStore {
    root: PathBuf,
    clock: Arc<dyn Clock>,
    auto_gc: Option<GcPolicy>,
}

impl SnapshotStore {
    /// Creates a store rooted at `root` using the real system clock and default
    /// auto-GC policy (7 days / 200 MiB).
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            clock: Arc::new(SystemClock),
            auto_gc: Some(GcPolicy::default()),
        }
    }

    /// Creates a store rooted at `root` with an injected [`Clock`].
    #[must_use]
    pub fn with_clock(root: PathBuf, clock: Arc<dyn Clock>) -> Self {
        Self {
            root,
            clock,
            auto_gc: Some(GcPolicy::default()),
        }
    }

    /// Creates a store rooted at `~/.appsnap`.
    pub fn default_home() -> Result<Self, StoreError> {
        let home = dirs::home_dir().ok_or(StoreError::NoHomeDir)?;
        Ok(Self::new(home.join(".appsnap")))
    }

    /// Overrides (or disables with `None`) the cheap GC check run on save.
    #[must_use]
    pub fn with_auto_gc(mut self, policy: Option<GcPolicy>) -> Self {
        self.auto_gc = policy;
        self
    }

    /// Returns the store root directory (e.g. `~/.appsnap`).
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the snapshots subdirectory (`<root>/snapshots`).
    #[must_use]
    pub fn snapshots_dir(&self) -> PathBuf {
        self.root.join("snapshots")
    }

    /// Returns the log-cursors subdirectory (`<root>/cursors`).
    #[must_use]
    pub fn cursors_dir(&self) -> PathBuf {
        self.root.join("cursors")
    }

    /// Returns a shared handle to the store's clock.
    #[must_use]
    pub fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    /// Atomically persists `<timestamp>-<slug>.json` and `<timestamp>-<slug>.txt`.
    pub fn save(
        &self,
        snapshot: &Snapshot,
        rendered_text: &str,
    ) -> Result<SavedSnapshot, StoreError> {
        let dir = self.snapshots_dir();
        fs::create_dir_all(&dir)?;

        let now = self.clock.now();
        let slug = snapshot.target.target_key();
        let stem = unique_stem(&dir, now, &slug);
        let json_path = dir.join(format!("{stem}.json"));
        let txt_path = dir.join(format!("{stem}.txt"));

        let json_bytes = serde_json::to_vec_pretty(snapshot)?;
        write_file_atomic(&json_path, &json_bytes)?;
        write_file_atomic(&txt_path, rendered_text.as_bytes())?;

        let size_bytes = (json_bytes.len() + rendered_text.len()) as u64;

        if let Some(policy) = self.auto_gc {
            let _ = self.gc(policy);
        }

        Ok(SavedSnapshot {
            id: stem,
            slug,
            captured_at: now,
            json_path,
            txt_path,
            target_label: snapshot.target.label.clone(),
            target_kind: snapshot.target.kind,
            size_bytes,
        })
    }

    /// Lists saved snapshots ordered newest-first.
    pub fn list_history(&self, limit: Option<usize>) -> Result<Vec<HistoryEntry>, StoreError> {
        let mut records = self.scan_records()?;
        // Sort newest-first (timestamp desc, then id desc).
        records.sort_by(|a, b| {
            b.captured_at
                .cmp(&a.captured_at)
                .then_with(|| b.id.cmp(&a.id))
        });

        if let Some(n) = limit {
            records.truncate(n);
        }

        let mut entries = Vec::with_capacity(records.len());
        for rec in records {
            let Some(json_path) = rec.json_path else {
                continue;
            };
            let (target_label, target_kind) = match self.load_snapshot(&json_path) {
                Ok(snap) => (Some(snap.target.label), Some(snap.target.kind)),
                Err(_) => (None, None),
            };
            entries.push(HistoryEntry {
                id: rec.id,
                slug: rec.slug,
                captured_at: rec.captured_at,
                json_path,
                txt_path: rec.txt_path,
                size_bytes: rec.size_bytes,
                target_label,
                target_kind,
            });
        }
        Ok(entries)
    }

    /// Loads the newest saved snapshot matching `target_key_or_label`.
    pub fn latest_for_target(
        &self,
        target_key_or_label: &str,
    ) -> Result<Option<(HistoryEntry, Snapshot)>, StoreError> {
        let want_slug = slugify(target_key_or_label);
        let mut records = self.scan_records()?;
        records.sort_by(|a, b| {
            b.captured_at
                .cmp(&a.captured_at)
                .then_with(|| b.id.cmp(&a.id))
        });

        for rec in records {
            if rec.slug != want_slug {
                continue;
            }
            let Some(json_path) = rec.json_path else {
                continue;
            };
            let snap = self.load_snapshot(&json_path)?;
            let entry = HistoryEntry {
                id: rec.id,
                slug: rec.slug,
                captured_at: rec.captured_at,
                json_path,
                txt_path: rec.txt_path,
                size_bytes: rec.size_bytes,
                target_label: Some(snap.target.label.clone()),
                target_kind: Some(snap.target.kind),
            };
            return Ok(Some((entry, snap)));
        }
        Ok(None)
    }

    /// Loads a saved snapshot from a `.json` file (bounded to `MAX_FRAME_BYTES`,
    /// rejecting symlinks).
    pub fn load_snapshot(&self, path: &Path) -> Result<Snapshot, StoreError> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(StoreError::InvalidPath(format!(
                "refusing to follow symlinked snapshot: {}",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(StoreError::InvalidPath(format!(
                "snapshot path is not a regular file: {}",
                path.display()
            )));
        }
        let file = File::open(path)?;
        let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_FRAME_BYTES));
        file.take((MAX_FRAME_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(StoreError::InvalidPath(format!(
                "snapshot exceeds maximum size of {MAX_FRAME_BYTES} bytes: {}",
                path.display()
            )));
        }
        let snapshot: Snapshot = serde_json::from_slice(&bytes)?;
        Ok(snapshot)
    }

    /// Applies age (`max_age_days`) and size (`max_bytes`) garbage collection to
    /// `<root>/snapshots`, removing oldest snapshot pairs first.
    pub fn gc(&self, policy: GcPolicy) -> Result<GcReport, StoreError> {
        let dir = self.snapshots_dir();
        if !dir.exists() {
            return Ok(GcReport::default());
        }

        let now = self.clock.now();
        let clamped_days = policy.max_age_days.min(36_500) as i64;
        let cutoff = now
            .checked_sub_signed(Duration::days(clamped_days))
            .unwrap_or(DateTime::<Utc>::MIN_UTC);

        let mut report = GcReport::default();

        // Clean up orphaned temporary files created by crashed writes in snapshots/ and cursors/.
        let cursors_dir = self.cursors_dir();
        let cursors_is_dir =
            fs::symlink_metadata(&cursors_dir).is_ok_and(|m| m.file_type().is_dir());
        for tmp_dir in [Some(&dir), cursors_is_dir.then_some(&cursors_dir)]
            .into_iter()
            .flatten()
        {
            for entry in fs::read_dir(tmp_dir)? {
                let entry = entry?;
                let path = entry.path();
                let file_type = entry.file_type()?;
                if !file_type.is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with(".tmp-") {
                    let meta = entry.metadata()?;
                    let modified: DateTime<Utc> =
                        meta.modified().map(DateTime::<Utc>::from).unwrap_or(now);
                    if now.signed_duration_since(modified) > Duration::hours(1)
                        && fs::remove_file(&path).is_ok()
                    {
                        report.removed_files += 1;
                        report.freed_bytes += meta.len();
                    }
                }
            }
        }

        let mut records = self.scan_records()?;
        // Sort oldest-first for eviction.
        records.sort_by(|a, b| {
            a.captured_at
                .cmp(&b.captured_at)
                .then_with(|| a.id.cmp(&b.id))
        });

        let mut kept = Vec::new();
        for rec in records {
            if rec.captured_at < cutoff {
                let (files, bytes) = remove_record(&rec);
                report.removed_snapshots += 1;
                report.removed_files += files;
                report.freed_bytes += bytes;
            } else {
                kept.push(rec);
            }
        }

        let mut total_bytes: u64 = kept.iter().map(|r| r.size_bytes).sum();
        let mut start_idx = 0usize;
        while total_bytes > policy.max_bytes && start_idx < kept.len() {
            let rec = &kept[start_idx];
            let (files, bytes) = remove_record(rec);
            total_bytes = total_bytes.saturating_sub(rec.size_bytes);
            report.removed_snapshots += 1;
            report.removed_files += files;
            report.freed_bytes += bytes;
            start_idx += 1;
        }

        report.remaining_snapshots = kept.len().saturating_sub(start_idx);
        report.remaining_bytes = total_bytes;
        Ok(report)
    }

    fn scan_records(&self) -> Result<Vec<DiskRecord>, StoreError> {
        let dir = self.snapshots_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }

        let mut grouped: BTreeMap<String, DiskRecord> = BTreeMap::new();
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if !file_type.is_file() {
                continue;
            }
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with(".tmp-") {
                continue;
            }

            let (stem, is_json) = if let Some(s) = name.strip_suffix(".json") {
                (s, true)
            } else if let Some(s) = name.strip_suffix(".appsnap.txt") {
                (s, false)
            } else if let Some(s) = name.strip_suffix(".txt") {
                (s, false)
            } else {
                continue;
            };

            let Some((captured_at, slug)) = parse_stem(stem) else {
                continue;
            };
            let len = entry.metadata()?.len();

            let rec = grouped
                .entry(stem.to_string())
                .or_insert_with(|| DiskRecord {
                    id: stem.to_string(),
                    slug,
                    captured_at,
                    json_path: None,
                    txt_path: None,
                    size_bytes: 0,
                });
            if is_json {
                rec.json_path = Some(path);
            } else {
                rec.txt_path = Some(path);
            }
            rec.size_bytes += len;
        }

        Ok(grouped.into_values().collect())
    }
}

#[derive(Debug)]
struct DiskRecord {
    id: String,
    slug: String,
    captured_at: DateTime<Utc>,
    json_path: Option<PathBuf>,
    txt_path: Option<PathBuf>,
    size_bytes: u64,
}

fn remove_record(rec: &DiskRecord) -> (usize, u64) {
    let mut files = 0usize;
    let mut bytes = 0u64;
    for path in [&rec.json_path, &rec.txt_path].into_iter().flatten() {
        let len = fs::symlink_metadata(path).map(|m| m.len()).unwrap_or(0);
        if fs::remove_file(path).is_ok() {
            files += 1;
            bytes += len;
        }
    }
    (files, bytes)
}

fn unique_stem(dir: &Path, now: DateTime<Utc>, slug: &str) -> String {
    let ts = now.format("%Y%m%dT%H%M%S%3fZ");
    let base = format!("{ts}-{slug}");
    if !dir.join(format!("{base}.json")).exists() && !dir.join(format!("{base}.txt")).exists() {
        return base;
    }
    for seq in 1u32..10_000 {
        let candidate = format!("{ts}_{seq:02}-{slug}");
        if !dir.join(format!("{candidate}.json")).exists()
            && !dir.join(format!("{candidate}.txt")).exists()
        {
            return candidate;
        }
    }
    let fallback = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{ts}_{fallback}-{slug}")
}

fn parse_stem(stem: &str) -> Option<(DateTime<Utc>, String)> {
    let (ts_part, slug) = stem.split_once('-')?;
    let ts_core = ts_part.split('_').next()?;
    let naive = NaiveDateTime::parse_from_str(ts_core, "%Y%m%dT%H%M%S%3fZ")
        .or_else(|_| NaiveDateTime::parse_from_str(ts_core, "%Y%m%dT%H%M%SZ"))
        .ok()?;
    let dt = DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc);
    Some((dt, slug.to_string()))
}

/// Atomically writes `bytes` to `dest` via a sibling temporary file + `sync_all` + rename.
pub(crate) fn write_file_atomic(dest: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let parent = dest
        .parent()
        .ok_or_else(|| StoreError::InvalidPath(dest.display().to_string()))?;
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| StoreError::InvalidPath(dest.display().to_string()))?;
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".tmp-{}-{seq}-{file_name}", std::process::id()));

    let write_result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(StoreError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, dest) {
        // On Windows, `rename` can fail if `dest` already exists; remove and retry once.
        if dest.symlink_metadata().is_ok() {
            let _ = fs::remove_file(dest);
            if let Err(retry_err) = fs::rename(&tmp_path, dest) {
                let _ = fs::remove_file(&tmp_path);
                return Err(StoreError::Io(retry_err));
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
            return Err(StoreError::Io(err));
        }
    }

    Ok(())
}
