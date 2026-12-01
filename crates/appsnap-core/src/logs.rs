//! Composable log stream, incremental batch, and per-agent cursor persistence
//! (`~/.appsnap/cursors/<agent>.json`).
//!
//! Designed for cross-platform (Windows & Linux) parity and to compose cleanly
//! with downstream features such as repeat collapsing (`GITH-8`) and
//! multi-source merged feeds (`GITH-9`).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::SecondsFormat;
use serde::{Deserialize, Serialize};

use crate::denylist;
use crate::model::{LogEntry, LogsSection, MAX_FRAME_BYTES, MAX_LOG_ENTRIES, slugify};
use crate::redact::redact_logs_section;
use crate::store::{Clock, SnapshotStore, StoreError, SystemClock, write_file_atomic};

/// Default agent cursor identifier when `--agent` / `agent_id` is omitted.
pub const DEFAULT_AGENT_ID: &str = "default";
/// Current persisted cursor schema version.
pub const CURSOR_SCHEMA_VERSION: u32 = 1;
/// Number of leading/trailing bytes hashed for log truncation/rotation checks.
pub const FILE_CURSOR_SAMPLE_BYTES: usize = 512;

/// Incremental log read result returned by `--since-last` / `appsnap_logs` /
/// `--follow` batches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogBatch {
    pub unchanged: bool,
    pub agent_id: String,
    pub cursor_key: String,
    pub logs: LogsSection,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_reason: Option<String>,
    #[serde(default = "default_true")]
    pub redacted: bool,
}

const fn default_true() -> bool {
    true
}

impl LogBatch {
    /// Builds a [`LogBatch`] from `logs`, applying hard caps and default-on
    /// secret redaction.
    #[must_use]
    pub fn from_section(
        agent_id: impl Into<String>,
        cursor_key: impl Into<String>,
        mut logs: LogsSection,
        redact: bool,
        reset_reason: Option<String>,
    ) -> Self {
        enforce_logs_cap(&mut logs);
        if redact {
            redact_logs_section(&mut logs);
        }
        let unchanged = logs.entries.is_empty();
        Self {
            unchanged,
            agent_id: agent_id.into(),
            cursor_key: cursor_key.into(),
            logs,
            reset_reason,
            redacted: redact,
        }
    }
}

/// Enforces [`MAX_LOG_ENTRIES`] on a standalone [`LogsSection`], retaining the
/// newest entries and preserving `total_count` / `truncated`.
pub fn enforce_logs_cap(logs: &mut LogsSection) {
    if logs.entries.len() > MAX_LOG_ENTRIES {
        let total = logs.effective_total();
        logs.total_count = Some(total);
        let drop_count = logs.entries.len() - MAX_LOG_ENTRIES;
        logs.entries.drain(..drop_count);
        logs.truncated = true;
    }
}

/// Persistent byte-offset cursor for a tailed log file, resilient to truncation
/// and rotation across Windows and Linux.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FileCursorState {
    pub path: String,
    pub offset: u64,
    pub file_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_hash: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_hash: Option<u64>,
}

/// Persistent cursor for ordered event streams (CDP console/exceptions,
/// `ChildLogBuffer`, or merged multi-source feeds).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StreamCursorState {
    pub stream_key: String,
    /// Optional monotonic sequence counter for in-memory sources.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequence: Option<u64>,
    /// Rolling tail of deterministic fingerprints (`<= MAX_LOG_ENTRIES`) for
    /// longest suffix-prefix overlap deduplication across reconnects.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tail_fingerprints: Vec<u64>,
}

impl StreamCursorState {
    /// Creates an empty cursor for `stream_key`.
    #[must_use]
    pub fn new(stream_key: impl Into<String>) -> Self {
        Self {
            stream_key: stream_key.into(),
            sequence: None,
            tail_fingerprints: Vec::new(),
        }
    }

    /// Advances the cursor against `entries` using longest suffix-prefix overlap
    /// and returns only the newly observed entries.
    pub fn advance(&mut self, entries: &[LogEntry]) -> Vec<LogEntry> {
        let new_fps: Vec<u64> = entries.iter().map(log_entry_fingerprint).collect();
        let overlap = longest_suffix_prefix_overlap(&self.tail_fingerprints, &new_fps);

        if entries.is_empty() {
            return Vec::new();
        }

        // Update rolling tail window up to MAX_LOG_ENTRIES.
        if new_fps.len() >= MAX_LOG_ENTRIES {
            let start = new_fps.len() - MAX_LOG_ENTRIES;
            self.tail_fingerprints = new_fps[start..].to_vec();
        } else if overlap == 0 && !self.tail_fingerprints.is_empty() {
            // Stream reset / target restarted: replace tail with new stream's entries.
            self.tail_fingerprints = new_fps;
        } else {
            let new_tail = &new_fps[overlap..];
            self.tail_fingerprints.extend_from_slice(new_tail);
            if self.tail_fingerprints.len() > MAX_LOG_ENTRIES {
                let drop_count = self.tail_fingerprints.len() - MAX_LOG_ENTRIES;
                self.tail_fingerprints.drain(..drop_count);
            }
        }

        entries[overlap..].to_vec()
    }

    /// Appends already-deduplicated live stream entries to the rolling tail
    /// without overlap stripping (used after initial replay on an open stream).
    pub fn record(&mut self, entries: &[LogEntry]) {
        if entries.is_empty() {
            return;
        }
        self.tail_fingerprints
            .extend(entries.iter().map(log_entry_fingerprint));
        if self.tail_fingerprints.len() > MAX_LOG_ENTRIES {
            let drop_count = self.tail_fingerprints.len() - MAX_LOG_ENTRIES;
            self.tail_fingerprints.drain(..drop_count);
        }
    }
}

/// Computes the longest `k` (`0 <= k <= min(prev.len(), next.len())`) such that
/// `prev[prev.len() - k..] == next[..k]`.
#[must_use]
pub fn longest_suffix_prefix_overlap(prev: &[u64], next: &[u64]) -> usize {
    let max_k = prev.len().min(next.len());
    for k in (1..=max_k).rev() {
        if prev[prev.len() - k..] == next[..k] {
            return k;
        }
    }
    0
}

/// Deterministic 64-bit FNV-1a hash used for log entry fingerprints and file
/// prefix/suffix checks.
#[must_use]
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

/// Deterministic fingerprint of a [`LogEntry`] across timestamp, level, source,
/// message, and optional location.
#[must_use]
pub fn log_entry_fingerprint(entry: &LogEntry) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    };
    feed(entry.timestamp.as_deref().unwrap_or("").as_bytes());
    feed(entry.level.short_tag().as_bytes());
    feed(entry.source.as_bytes());
    feed(entry.message.as_bytes());
    feed(entry.location.as_deref().unwrap_or("").as_bytes());
    hash
}

/// Per-agent persisted cursor state stored at `~/.appsnap/cursors/<agent>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCursorFile {
    pub schema_version: u32,
    pub agent_id: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub files: BTreeMap<String, FileCursorState>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub streams: BTreeMap<String, StreamCursorState>,
}

impl AgentCursorFile {
    #[must_use]
    pub fn new(agent_id: impl Into<String>, updated_at: impl Into<String>) -> Self {
        Self {
            schema_version: CURSOR_SCHEMA_VERSION,
            agent_id: agent_id.into(),
            updated_at: updated_at.into(),
            files: BTreeMap::new(),
            streams: BTreeMap::new(),
        }
    }
}

/// File-backed per-agent cursor store rooted at `<store_root>/cursors/`.
pub struct LogCursorStore {
    root: PathBuf,
    clock: Arc<dyn Clock>,
}

impl LogCursorStore {
    /// Creates a cursor store under `<store_root>/cursors/`.
    #[must_use]
    pub fn new(store_root: PathBuf) -> Self {
        Self {
            root: store_root,
            clock: Arc::new(SystemClock),
        }
    }

    /// Creates a cursor store sharing the root and clock of a [`SnapshotStore`].
    #[must_use]
    pub fn from_snapshot_store(store: &SnapshotStore) -> Self {
        Self {
            root: store.root().to_path_buf(),
            clock: store.clock(),
        }
    }

    /// Creates a cursor store rooted at `~/.appsnap`.
    pub fn default_home() -> Result<Self, StoreError> {
        let home = dirs::home_dir().ok_or(StoreError::NoHomeDir)?;
        Ok(Self::new(home.join(".appsnap")))
    }

    /// Returns `<root>/cursors`.
    #[must_use]
    pub fn cursors_dir(&self) -> PathBuf {
        self.root.join("cursors")
    }

    /// Resolves the validated cursor JSON file path for `agent_id`.
    pub fn cursor_path(&self, agent_id: &str) -> Result<PathBuf, StoreError> {
        let file_stem = sanitize_agent_id(agent_id)?;
        let dir = self.cursors_dir();
        denylist::check_path(&dir)
            .map_err(|e| StoreError::InvalidPath(format!("ADR-006 refused cursor dir: {e}")))?;
        let path = dir.join(format!("{file_stem}.json"));
        denylist::check_path(&path)
            .map_err(|e| StoreError::InvalidPath(format!("ADR-006 refused cursor path: {e}")))?;
        Ok(path)
    }

    /// Loads the persisted cursor file for `agent_id`, or returns a fresh empty
    /// [`AgentCursorFile`] if none exists yet. Rejects symlinks and oversized files.
    pub fn load(&self, agent_id: &str) -> Result<AgentCursorFile, StoreError> {
        let trimmed = agent_id.trim();
        let effective_id = if trimmed.is_empty() {
            DEFAULT_AGENT_ID
        } else {
            trimmed
        };
        let path = self.cursor_path(effective_id)?;
        let dir = self.cursors_dir();
        if let Ok(dir_meta) = fs::symlink_metadata(&dir)
            && dir_meta.file_type().is_symlink()
        {
            return Err(StoreError::InvalidPath(format!(
                "refusing to follow symlinked cursors directory: {}",
                dir.display()
            )));
        }

        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let now = self.clock.now().to_rfc3339_opts(SecondsFormat::Secs, true);
                return Ok(AgentCursorFile::new(effective_id, now));
            }
            Err(err) => return Err(StoreError::Io(err)),
        };

        if meta.file_type().is_symlink() {
            return Err(StoreError::InvalidPath(format!(
                "refusing to follow symlinked cursor file: {}",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(StoreError::InvalidPath(format!(
                "cursor path is not a regular file: {}",
                path.display()
            )));
        }

        let file = File::open(&path)?;
        let mut bytes = Vec::with_capacity((meta.len() as usize).min(MAX_FRAME_BYTES));
        file.take((MAX_FRAME_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FRAME_BYTES {
            return Err(StoreError::InvalidPath(format!(
                "cursor file exceeds maximum size of {MAX_FRAME_BYTES} bytes: {}",
                path.display()
            )));
        }

        let parsed: AgentCursorFile = serde_json::from_slice(&bytes)?;
        Ok(parsed)
    }

    /// Atomically persists `cursor` to `<root>/cursors/<agent>.json`.
    pub fn save(&self, cursor: &mut AgentCursorFile) -> Result<PathBuf, StoreError> {
        let dir = self.cursors_dir();
        denylist::check_path(&dir)
            .map_err(|e| StoreError::InvalidPath(format!("ADR-006 refused cursor dir: {e}")))?;
        if let Ok(dir_meta) = fs::symlink_metadata(&dir)
            && dir_meta.file_type().is_symlink()
        {
            return Err(StoreError::InvalidPath(format!(
                "refusing to write into symlinked cursors directory: {}",
                dir.display()
            )));
        }
        fs::create_dir_all(&dir)?;

        let path = self.cursor_path(&cursor.agent_id)?;
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
        {
            return Err(StoreError::InvalidPath(format!(
                "refusing to overwrite symlinked cursor file: {}",
                path.display()
            )));
        }

        cursor.schema_version = CURSOR_SCHEMA_VERSION;
        cursor.updated_at = self.clock.now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let bytes = serde_json::to_vec_pretty(cursor)?;
        write_file_atomic(&path, &bytes)?;
        Ok(path)
    }
}

/// Validates and converts an agent identifier into a safe filename stem.
/// Rejects NUL bytes, path separators, and traversal segments (`..`).
pub fn sanitize_agent_id(raw: &str) -> Result<String, StoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(DEFAULT_AGENT_ID.to_string());
    }
    if trimmed.contains('\0') {
        return Err(StoreError::InvalidPath(
            "agent ID must not contain NUL bytes".to_string(),
        ));
    }
    if trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains("..") {
        return Err(StoreError::InvalidPath(format!(
            "agent ID `{trimmed}` contains unsafe path characters"
        )));
    }
    let slug = slugify(trimmed);
    // Preserve uniqueness when case or punctuation differs (e.g. `agent-A` vs `agent-B`).
    let candidate = if slug == trimmed {
        slug
    } else {
        let hash = fnv1a_64(trimmed.as_bytes());
        format!("{slug}-{:08x}", (hash & 0xffff_ffff) as u32)
    };
    if is_windows_reserved_stem(&candidate) {
        let hash = fnv1a_64(trimmed.as_bytes());
        Ok(format!(
            "agent-{candidate}-{:08x}",
            (hash & 0xffff_ffff) as u32
        ))
    } else {
        Ok(candidate)
    }
}

fn is_windows_reserved_stem(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    matches!(
        stem.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Produces a stable cross-platform map key for a log file path.
#[must_use]
pub fn normalize_cursor_path_key(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let text = resolved.to_string_lossy();
    let stripped = text.strip_prefix(r"\\?\").unwrap_or(&text);
    #[cfg(windows)]
    {
        stripped.replace('\\', "/").to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        stripped.to_string()
    }
}
