//! Bounded read-only log file tailer and thread-safe child stdout/stderr ring
//! buffer + runner helper (`appsnap run`).

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use appsnap_core::denylist::{check_path, check_process, is_denied_text};
use appsnap_core::{
    CollectorError, FILE_CURSOR_SAMPLE_BYTES, FileCursorState, LogEntry, LogLevel, LogsSection,
    MAX_LOG_ENTRIES, fnv1a_64, normalize_cursor_path_key,
};
use chrono::Utc;

/// Default maximum tail bytes read from the end of each log file (256 KiB).
pub const DEFAULT_LOG_TAIL_BYTES: usize = 256 * 1024;
/// Maximum bytes retained for a single log line to prevent unbounded allocation
/// on malformed or binary log streams.
pub const MAX_LOG_LINE_BYTES: usize = 16 * 1024;

/// Parses a single log line into a `LogEntry`, extracting an optional leading
/// timestamp and inferring severity (`Error`, `Warn`, `Debug`, or `default_level`).
#[must_use]
pub fn parse_log_line(source: &str, raw_line: &str, default_level: LogLevel) -> LogEntry {
    let trimmed = raw_line.trim_end_matches(['\r', '\n']);
    let (timestamp, rest) = split_leading_timestamp(trimmed);
    let level = infer_log_level(rest, default_level);

    LogEntry {
        timestamp,
        level,
        source: source.to_string(),
        message: rest.trim().to_string(),
        location: None,
    }
}

fn split_leading_timestamp(line: &str) -> (Option<String>, &str) {
    let s = line.trim_start();
    if s.is_empty() {
        return (None, s);
    }

    // Strip optional surrounding brackets `[2026-11-28T14:02:11.204Z]` or `[14:02:11.204]`.
    if let Some(after_open) = s.strip_prefix('[')
        && let Some(close) = after_open.find(']')
    {
        let candidate = &after_open[..close];
        if looks_like_timestamp(candidate) {
            return (
                Some(candidate.to_string()),
                after_open[close + 1..].trim_start(),
            );
        }
    }

    // ISO date + time separated by space: `2026-11-28 14:02:11.204 msg`
    if s.len() >= 19
        && s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
        && (s.as_bytes()[10] == b' ' || s.as_bytes()[10] == b'T')
        && s.as_bytes()[13] == b':'
        && s.as_bytes()[16] == b':'
    {
        let end = s[19..]
            .find(|c: char| c.is_whitespace())
            .map_or(s.len(), |idx| 19 + idx);
        let candidate = &s[..end];
        if looks_like_timestamp(candidate) {
            return (Some(candidate.to_string()), s[end..].trim_start());
        }
    }

    // Bare `HH:MM:SS` or `HH:MM:SS.mmm` token.
    let first_end = s.find(char::is_whitespace).unwrap_or(s.len());
    let first = &s[..first_end];
    if looks_like_timestamp(first) {
        return (Some(first.to_string()), s[first_end..].trim_start());
    }

    (None, s)
}

fn looks_like_timestamp(tok: &str) -> bool {
    let b = tok.as_bytes();
    // HH:MM:SS(.mmm)?
    if b.len() >= 8
        && b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2] == b':'
        && b[3].is_ascii_digit()
        && b[4].is_ascii_digit()
        && b[5] == b':'
        && b[6].is_ascii_digit()
        && b[7].is_ascii_digit()
    {
        return true;
    }
    // YYYY-MM-DD[T ]HH:MM:SS...
    b.len() >= 19
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[4] == b'-'
        && b[5..7].iter().all(u8::is_ascii_digit)
        && b[7] == b'-'
        && b[8..10].iter().all(u8::is_ascii_digit)
        && (b[10] == b'T' || b[10] == b' ')
        && b[11..13].iter().all(u8::is_ascii_digit)
        && b[13] == b':'
        && b[14..16].iter().all(u8::is_ascii_digit)
        && b[16] == b':'
        && b[17..19].iter().all(u8::is_ascii_digit)
}

fn infer_log_level(text: &str, default_level: LogLevel) -> LogLevel {
    let upper = text.to_ascii_uppercase();
    for token in upper.split(|c: char| !c.is_ascii_alphanumeric()).take(8) {
        match token {
            "ERR" | "ERROR" | "FATAL" | "CRIT" | "CRITICAL" | "PANIC" | "EXCEPTION" => {
                return LogLevel::Error;
            }
            "WRN" | "WARN" | "WARNING" => return LogLevel::Warn,
            "DBG" | "DEBUG" | "TRACE" => return LogLevel::Debug,
            "INF" | "INFO" => return LogLevel::Info,
            _ => {}
        }
    }
    if upper.contains("TRACEBACK") || upper.contains("UNHANDLED") || upper.contains("SEGFAULT") {
        return LogLevel::Error;
    }
    default_level
}

/// Result of reading new log lines from a file relative to an optional
/// [`FileCursorState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncrementalFileRead {
    pub entries: Vec<LogEntry>,
    pub total_seen: usize,
    pub truncated: bool,
    pub reset: bool,
    pub reset_reason: Option<String>,
    pub next_cursor: FileCursorState,
}

/// Tails the end of a single log file strictly read-only (`File::open`),
/// bounding both bytes read (`max_bytes`) and lines returned (`max_lines`).
///
/// Returns `(entries, total_lines_observed_or_estimated, truncated)`.
pub fn tail_log_file(
    path: &Path,
    max_lines: usize,
    max_bytes: usize,
) -> Result<(Vec<LogEntry>, usize, bool), CollectorError> {
    let read = read_log_file_incremental(path, None, max_lines, max_bytes)?;
    Ok((read.entries, read.total_seen, read.truncated))
}

/// Reads log entries from `path` strictly read-only, resuming from `cursor`
/// when valid or resetting cleanly when the file was truncated or rotated.
pub fn read_log_file_incremental(
    path: &Path,
    cursor: Option<&FileCursorState>,
    max_lines: usize,
    max_bytes: usize,
) -> Result<IncrementalFileRead, CollectorError> {
    let (mut file, file_len, source, canonical_key) = open_checked_log_file(path)?;
    let max_bytes_u64 = (max_bytes.max(1)) as u64;

    let (read_start, sought_mid_file, reset, reset_reason) = match cursor {
        None => {
            let sought = file_len > max_bytes_u64;
            let start = if sought { file_len - max_bytes_u64 } else { 0 };
            (start, sought, false, None)
        }
        Some(prev) => {
            if file_len < prev.offset {
                let sought = file_len > max_bytes_u64;
                let start = if sought { file_len - max_bytes_u64 } else { 0 };
                (
                    start,
                    sought,
                    true,
                    Some(format!(
                        "log file `{source}` truncated ({} -> {file_len} bytes); cursor reset",
                        prev.offset
                    )),
                )
            } else if prev.offset == 0 {
                let sought = file_len > max_bytes_u64;
                let start = if sought { file_len - max_bytes_u64 } else { 0 };
                (start, sought, false, None)
            } else if cursor_matches_file(&mut file, prev)? {
                if file_len == prev.offset {
                    let mut next = prev.clone();
                    next.path = canonical_key;
                    return Ok(IncrementalFileRead {
                        entries: Vec::new(),
                        total_seen: 0,
                        truncated: false,
                        reset: false,
                        reset_reason: None,
                        next_cursor: next,
                    });
                }
                let unread = file_len - prev.offset;
                let sought = unread > max_bytes_u64;
                let start = if sought {
                    file_len - max_bytes_u64
                } else {
                    prev.offset
                };
                (start, sought, false, None)
            } else {
                let sought = file_len > max_bytes_u64;
                let start = if sought { file_len - max_bytes_u64 } else { 0 };
                (
                    start,
                    sought,
                    true,
                    Some(format!(
                        "log file `{source}` rotated or replaced; cursor reset"
                    )),
                )
            }
        }
    };

    file.seek(SeekFrom::Start(read_start))?;
    let expected_cap = (file_len.saturating_sub(read_start)).min(max_bytes_u64) as usize;
    let mut raw = Vec::with_capacity(expected_cap);
    (&mut file).take(max_bytes_u64).read_to_end(&mut raw)?;
    let next_offset = read_start.saturating_add(raw.len() as u64);

    let (entries, total_seen, line_truncated) =
        parse_log_chunk(&source, &raw, sought_mid_file, max_lines);
    let (head_hash, tail_hash) = compute_file_edge_hashes(&mut file, next_offset)?;

    Ok(IncrementalFileRead {
        entries,
        total_seen,
        truncated: sought_mid_file || line_truncated,
        reset,
        reset_reason,
        next_cursor: FileCursorState {
            path: canonical_key,
            offset: next_offset,
            file_len,
            head_hash,
            tail_hash,
        },
    })
}

/// Reads incremental entries across multiple `--log` files strictly read-only,
/// updating `cursors` (keyed by canonical file path) in place.
pub fn collect_log_files_incremental(
    paths: &[PathBuf],
    cursors: &mut std::collections::BTreeMap<String, FileCursorState>,
    max_entries: usize,
) -> Result<(Vec<LogEntry>, usize, bool, Vec<String>), CollectorError> {
    for path in paths {
        check_path(path)?;
    }

    let cap = max_entries.min(MAX_LOG_ENTRIES);
    let mut combined = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;
    let mut reset_reasons = Vec::new();

    for path in paths {
        let key = normalize_cursor_path_key(path);
        let prev = cursors.get(&key);
        let read = read_log_file_incremental(path, prev, cap, DEFAULT_LOG_TAIL_BYTES)?;
        total = total.saturating_add(read.total_seen);
        truncated |= read.truncated;
        if let Some(reason) = read.reset_reason {
            reset_reasons.push(reason);
        }
        cursors.insert(read.next_cursor.path.clone(), read.next_cursor);
        combined.extend(read.entries);
    }

    if combined.len() > cap {
        let drop_count = combined.len() - cap;
        combined.drain(..drop_count);
        truncated = true;
    }

    let effective_total = total.max(combined.len());
    Ok((combined, effective_total, truncated, reset_reasons))
}

fn open_checked_log_file(path: &Path) -> Result<(File, u64, String, String), CollectorError> {
    check_path(path)?;

    let sym_meta = fs::symlink_metadata(path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(CollectorError::Unsupported(format!(
            "refusing to follow symlink log path `{}`",
            path.display()
        )));
    }
    if !sym_meta.is_file() {
        return Err(CollectorError::Unsupported(format!(
            "log path `{}` is not a regular file",
            path.display()
        )));
    }
    if let Ok(canon) = fs::canonicalize(path) {
        check_path(&canon)?;
    }

    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    let source = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("log")
        .to_string();
    let canonical_key = normalize_cursor_path_key(path);
    Ok((file, file_len, source, canonical_key))
}

fn parse_log_chunk(
    source: &str,
    raw: &[u8],
    drop_leading_partial: bool,
    max_lines: usize,
) -> (Vec<LogEntry>, usize, bool) {
    let mut text = String::from_utf8_lossy(raw).into_owned();
    if drop_leading_partial {
        if let Some(nl) = text.find('\n') {
            text.drain(..=nl);
        } else {
            text.clear();
        }
    }

    let cap = max_lines.min(MAX_LOG_ENTRIES);
    let mut ring: VecDeque<LogEntry> = VecDeque::with_capacity(cap.min(64));
    let mut total_seen = 0usize;

    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        total_seen += 1;
        let clipped = if line.len() > MAX_LOG_LINE_BYTES {
            clip_utf8_bytes(line, MAX_LOG_LINE_BYTES)
        } else {
            line
        };
        let entry = parse_log_line(source, clipped, LogLevel::Info);
        if cap > 0 {
            if ring.len() == cap {
                ring.pop_front();
            }
            ring.push_back(entry);
        }
    }

    let truncated = total_seen > ring.len();
    (ring.into_iter().collect(), total_seen, truncated)
}

fn cursor_matches_file(file: &mut File, prev: &FileCursorState) -> Result<bool, CollectorError> {
    let (Some(expected_head), Some(expected_tail)) = (prev.head_hash, prev.tail_hash) else {
        return Ok(false);
    };
    let (actual_head, actual_tail) = compute_file_edge_hashes(file, prev.offset)?;
    Ok(actual_head == Some(expected_head) && actual_tail == Some(expected_tail))
}

fn compute_file_edge_hashes(
    file: &mut File,
    offset: u64,
) -> Result<(Option<u64>, Option<u64>), CollectorError> {
    if offset == 0 {
        return Ok((None, None));
    }
    let sample_len = (offset as usize).min(FILE_CURSOR_SAMPLE_BYTES);
    let mut head_buf = vec![0u8; sample_len];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut head_buf)?;
    let head_hash = fnv1a_64(&head_buf);

    let tail_hash = if offset <= FILE_CURSOR_SAMPLE_BYTES as u64 {
        head_hash
    } else {
        let tail_start = offset - sample_len as u64;
        let mut tail_buf = vec![0u8; sample_len];
        file.seek(SeekFrom::Start(tail_start))?;
        file.read_exact(&mut tail_buf)?;
        fnv1a_64(&tail_buf)
    };

    Ok((Some(head_hash), Some(tail_hash)))
}

/// Tails multiple log files strictly read-only, enforcing ADR-006 on every path
/// before reading any file.
pub fn collect_log_files(
    paths: &[PathBuf],
    max_entries: usize,
) -> Result<(Vec<LogEntry>, usize, bool), CollectorError> {
    for path in paths {
        check_path(path)?;
    }

    let cap = max_entries.min(MAX_LOG_ENTRIES);
    let mut combined = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;

    for path in paths {
        let (entries, file_total, file_truncated) =
            tail_log_file(path, cap, DEFAULT_LOG_TAIL_BYTES)?;
        total = total.saturating_add(file_total);
        truncated |= file_truncated;
        combined.extend(entries);
    }

    if combined.len() > cap {
        let drop_count = combined.len() - cap;
        combined.drain(..drop_count);
        truncated = true;
    }

    let effective_total = total.max(combined.len());
    Ok((combined, effective_total, truncated))
}

/// Thread-safe bounded ring buffer for capturing child process stdout/stderr
/// (used by `appsnap run` and `NativeCollector`).
#[derive(Debug, Clone)]
pub struct ChildLogBuffer {
    inner: Arc<Mutex<ChildLogInner>>,
}

#[derive(Debug)]
struct ChildLogInner {
    capacity: usize,
    entries: VecDeque<LogEntry>,
    total_count: usize,
    truncated: bool,
}

impl Default for ChildLogBuffer {
    fn default() -> Self {
        Self::new(MAX_LOG_ENTRIES)
    }
}

/// Incremental read result from [`ChildLogBuffer::read_since`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildLogRead {
    pub entries: Vec<LogEntry>,
    pub next_cursor: usize,
    pub total_count: usize,
    pub dropped: usize,
}

impl ChildLogBuffer {
    /// Creates a new ring buffer retaining at most `capacity` newest entries
    /// (clamped to `1..=MAX_LOG_ENTRIES`).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(1, MAX_LOG_ENTRIES);
        Self {
            inner: Arc::new(Mutex::new(ChildLogInner {
                capacity: cap,
                entries: VecDeque::with_capacity(cap.min(64)),
                total_count: 0,
                truncated: false,
            })),
        }
    }

    /// Pushes a single line from `stream` (typically `"stdout"` or `"stderr"`).
    pub fn push_line(&self, stream: &str, line: &str) {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            return;
        }
        let clipped = if trimmed.len() > MAX_LOG_LINE_BYTES {
            clip_utf8_bytes(trimmed, MAX_LOG_LINE_BYTES)
        } else {
            trimmed
        };
        let default_level = if stream.eq_ignore_ascii_case("stderr") {
            LogLevel::Warn
        } else {
            LogLevel::Info
        };
        let mut entry = parse_log_line(stream, clipped, default_level);
        if entry.timestamp.is_none() {
            entry.timestamp = Some(Utc::now().format("%H:%M:%S%.3fZ").to_string());
        }

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.total_count = guard.total_count.saturating_add(1);
        if guard.entries.len() == guard.capacity {
            guard.entries.pop_front();
            guard.truncated = true;
        }
        guard.entries.push_back(entry);
    }

    /// Returns a cloned snapshot of `(entries, total_count, truncated)`.
    #[must_use]
    pub fn snapshot_entries(&self) -> (Vec<LogEntry>, usize, bool) {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (
            guard.entries.iter().cloned().collect(),
            guard.total_count,
            guard.truncated,
        )
    }

    /// Reads only entries pushed since `cursor` (a prior `total_count`),
    /// returning the new entries, updated cursor, current `total_count`, and
    /// any entries evicted before being read.
    #[must_use]
    pub fn read_since(&self, cursor: usize) -> ChildLogRead {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let unread = guard.total_count.saturating_sub(cursor);
        let take_count = unread.min(guard.entries.len());
        let dropped = unread.saturating_sub(take_count);
        let start = guard.entries.len().saturating_sub(take_count);
        let entries = guard.entries.iter().skip(start).cloned().collect();
        ChildLogRead {
            entries,
            next_cursor: guard.total_count,
            total_count: guard.total_count,
            dropped,
        }
    }

    /// Appends all currently buffered entries into `section`, preserving totals
    /// and truncation metadata.
    pub fn copy_into(&self, section: &mut LogsSection) {
        let (entries, total, truncated) = self.snapshot_entries();
        if entries.is_empty() && total == 0 {
            return;
        }
        let prior_total = section.effective_total();
        section.entries.extend(entries);
        section.total_count = Some(prior_total.saturating_add(total));
        section.truncated |= truncated;
    }

    /// Number of retained entries currently stored in the ring buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .len()
    }

    /// Returns `true` if no entries have been buffered yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total lines received since buffer creation (including evicted lines).
    #[must_use]
    pub fn total_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_count
    }

    /// Spawns a background reader thread that reads `reader` line-by-line (with
    /// per-line byte bounding), optionally tees each line to `tee`, and pushes
    /// entries into this `ChildLogBuffer`.
    pub fn attach_reader<R>(
        &self,
        reader: R,
        stream_name: &'static str,
        mut tee: Option<Box<dyn Write + Send>>,
    ) -> JoinHandle<()>
    where
        R: Read + Send + 'static,
    {
        let buf_handle = self.clone();
        thread::spawn(move || {
            let mut br = BufReader::new(reader);
            let mut line_bytes = Vec::with_capacity(256);
            loop {
                line_bytes.clear();
                match read_bounded_line(&mut br, &mut line_bytes, MAX_LOG_LINE_BYTES) {
                    Ok(0) => break,
                    Ok(_) => {
                        if let Some(writer) = tee.as_mut() {
                            let _ = writer.write_all(&line_bytes);
                            let _ = writer.flush();
                        }
                        let text = String::from_utf8_lossy(&line_bytes);
                        buf_handle.push_line(stream_name, &text);
                    }
                    Err(_) => break,
                }
            }
        })
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            let room = max_bytes.saturating_sub(out.len());
            if room > 0 {
                out.extend_from_slice(&available[..take.min(room)]);
            }
            reader.consume(take);
            total += take;
            return Ok(total);
        }
        let len = available.len();
        let room = max_bytes.saturating_sub(out.len());
        if room > 0 {
            out.extend_from_slice(&available[..len.min(room)]);
        }
        reader.consume(len);
        total += len;
    }
}

/// How long to keep reading a stopped child's remaining output. Processes it
/// started may outlive it and keep its pipes open.
const STOP_DRAIN: Duration = Duration::from_millis(500);

/// Handle to a child process spawned by `appsnap run` with stdout/stderr teed
/// into a `ChildLogBuffer`.
pub struct ManagedChild {
    child: Child,
    buffer: ChildLogBuffer,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
}

impl ManagedChild {
    /// OS process ID of the spawned child.
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Shared log buffer receiving the child's stdout and stderr.
    #[must_use]
    pub fn buffer(&self) -> &ChildLogBuffer {
        &self.buffer
    }

    /// Non-blocking poll for child exit status.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// Blocks until the child exits and joins the stdout/stderr tee threads so
    /// all output is flushed into `buffer()`.
    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.child.wait()?;
        self.join_io();
        Ok(status)
    }

    /// Polls for child exit up to `timeout`. Joins I/O threads if the child
    /// exited within `timeout`.
    pub fn wait_timeout(&mut self, timeout: Duration) -> io::Result<Option<ExitStatus>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait()? {
                self.join_io();
                return Ok(Some(status));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let remaining = deadline.saturating_duration_since(now);
            thread::sleep(remaining.min(Duration::from_millis(20)));
        }
    }

    /// Terminates the child process and flushes the output it already wrote.
    /// Doesn't wait for processes the child started, which may keep running.
    pub fn kill(&mut self) -> io::Result<()> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.drain_io(STOP_DRAIN);
        Ok(())
    }

    /// Joins the stdout and stderr tee threads once pipes have closed.
    pub fn join_io(&mut self) {
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }

    /// Like [`Self::join_io`], but leaves threads that are still reading after
    /// `timeout` to end on their own when the pipes close.
    fn drain_io(&mut self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        for slot in [&mut self.stdout_thread, &mut self.stderr_thread] {
            let Some(handle) = slot.take() else {
                continue;
            };
            while !handle.is_finished() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            if handle.is_finished() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        self.drain_io(STOP_DRAIN);
    }
}

/// Spawns `program` with `args`, piping and teeing stdout/stderr into `buffer`
/// (and optionally mirroring them to this process's stdout/stderr when
/// `tee_stdio` is `true`).
///
/// Refuses to spawn ADR-006 protected binaries or arguments referencing them.
pub fn spawn_managed_child(
    program: &str,
    args: &[String],
    tee_stdio: bool,
    buffer: ChildLogBuffer,
) -> Result<ManagedChild, CollectorError> {
    let stdout_sink: Option<Box<dyn Write + Send>> = if tee_stdio {
        Some(Box::new(io::stdout()))
    } else {
        None
    };
    let stderr_sink: Option<Box<dyn Write + Send>> = if tee_stdio {
        Some(Box::new(io::stderr()))
    } else {
        None
    };
    spawn_managed_child_with_sinks(program, args, stdout_sink, stderr_sink, buffer)
}

/// Spawns `program` with `args`, teeing stdout/stderr into `buffer` and custom
/// `Write` sinks (ideal for CLI forwarding and deterministic testing).
pub fn spawn_managed_child_with_sinks(
    program: &str,
    args: &[String],
    stdout_sink: Option<Box<dyn Write + Send>>,
    stderr_sink: Option<Box<dyn Write + Send>>,
    buffer: ChildLogBuffer,
) -> Result<ManagedChild, CollectorError> {
    check_process(Some(program), Some(program))?;
    if is_denied_text(program) {
        return Err(CollectorError::DeniedTarget {
            target: program.to_string(),
            reason: "protected by ADR-006 proxy denylist".to_string(),
        });
    }
    for arg in args {
        if is_denied_text(arg) {
            return Err(CollectorError::DeniedTarget {
                target: arg.clone(),
                reason: "argument references ADR-006 protected proxy".to_string(),
            });
        }
    }

    let mut child = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let stdout_thread = child
        .stdout
        .take()
        .map(|out| buffer.attach_reader(out, "stdout", stdout_sink));
    let stderr_thread = child
        .stderr
        .take()
        .map(|err| buffer.attach_reader(err, "stderr", stderr_sink));

    Ok(ManagedChild {
        child,
        buffer,
        stdout_thread,
        stderr_thread,
    })
}

fn clip_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}
