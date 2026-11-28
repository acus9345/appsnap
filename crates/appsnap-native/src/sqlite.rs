//! Pure-Rust, strictly read-only SQLite 3 table & row-count inspector.
//!
//! Opens database files (and optional sibling `-wal` files) exclusively with
//! `std::fs::File::open` so it **never** creates, locks, checkpoints, or mutates
//! `-wal`, `-shm`, or `-journal` files (ADR-008 / read-only guarantee).

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use appsnap_core::CollectorError;
use appsnap_core::denylist::check_path;

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const WAL_MAGIC_LE: u32 = 0x377f_0682;
const WAL_MAGIC_BE: u32 = 0x377f_0683;

/// Safety cap on total pages traversed per SQLite database inspection.
const MAX_SQLITE_PAGES_VISITED: usize = 50_000;
/// Safety cap on WAL bytes loaded into the in-memory page overlay (16 MiB).
pub const MAX_WAL_OVERLAY_BYTES: usize = 16 * 1024 * 1024;
/// Safety cap on tables reported per SQLite database.
const MAX_TABLES_PER_DB: usize = 256;

/// Table name and exact row count extracted read-only from a SQLite database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteTableInfo {
    pub name: String,
    pub row_count: u64,
}

/// Summary metadata for an inspected SQLite 3 database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteSummary {
    pub file_size: u64,
    pub page_size: u32,
    pub wal_applied: bool,
    pub tables: Vec<SqliteTableInfo>,
    pub truncated: bool,
}

/// Returns `true` if `path` is a readable non-symlink regular file starting
/// with the 16-byte SQLite 3 magic header (`"SQLite format 3\0"`).
#[must_use]
pub fn is_sqlite_file(path: &Path) -> bool {
    if check_path(path).is_err() {
        return false;
    }
    let Ok(sym_meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return false;
    }
    if let Ok(canon) = fs::canonicalize(path)
        && check_path(&canon).is_err()
    {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 16];
    file.read_exact(&mut magic).is_ok() && &magic == SQLITE_MAGIC
}

/// Inspects a SQLite 3 database strictly read-only, returning user tables and
/// row counts without ever creating or modifying WAL/SHM/journal files.
pub fn inspect_sqlite_readonly(path: &Path) -> Result<SqliteSummary, CollectorError> {
    check_path(path)?;

    let sym_meta = fs::symlink_metadata(path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(CollectorError::Unsupported(format!(
            "refusing to follow symlink database path `{}`",
            path.display()
        )));
    }
    if !sym_meta.is_file() {
        return Err(CollectorError::Unsupported(format!(
            "database path `{}` is not a regular file",
            path.display()
        )));
    }
    if let Ok(canon) = fs::canonicalize(path) {
        check_path(&canon)?;
    }

    let mut reader = ReadOnlySqlite::open(path)?;
    let mut truncated = false;
    let schema_tables = reader.read_user_tables(&mut truncated)?;

    let mut tables = Vec::with_capacity(schema_tables.len().min(MAX_TABLES_PER_DB));
    let mut total_pages_budget = MAX_SQLITE_PAGES_VISITED;

    for (name, rootpage) in schema_tables {
        if tables.len() >= MAX_TABLES_PER_DB {
            truncated = true;
            break;
        }
        let row_count = if rootpage == 0 {
            0
        } else {
            reader.count_btree_rows(rootpage, &mut total_pages_budget, &mut truncated)?
        };
        tables.push(SqliteTableInfo { name, row_count });
    }

    tables.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(SqliteSummary {
        file_size: reader.file_size,
        page_size: reader.page_size,
        wal_applied: !reader.wal_overlay.is_empty(),
        tables,
        truncated,
    })
}

struct ReadOnlySqlite {
    file: File,
    file_size: u64,
    page_size: u32,
    usable_size: u32,
    wal_overlay: HashMap<u32, Vec<u8>>,
}

impl ReadOnlySqlite {
    fn open(path: &Path) -> Result<Self, CollectorError> {
        let mut file = File::open(path)?;
        let file_size = file.metadata()?.len();
        if file_size < 100 {
            return Err(CollectorError::Protocol(format!(
                "`{}` is smaller than a 100-byte SQLite header",
                path.display()
            )));
        }

        let mut header = [0u8; 100];
        file.read_exact(&mut header)?;
        if &header[..16] != SQLITE_MAGIC {
            return Err(CollectorError::Protocol(format!(
                "`{}` does not have a SQLite 3 header",
                path.display()
            )));
        }

        let raw_page_size = u16::from_be_bytes([header[16], header[17]]);
        let page_size: u32 = match raw_page_size {
            1 => 65_536,
            n if n >= 512 && n.is_power_of_two() => u32::from(n),
            other => {
                return Err(CollectorError::Protocol(format!(
                    "invalid SQLite page size {other} in `{}`",
                    path.display()
                )));
            }
        };

        let reserved = u32::from(header[20]);
        let usable_size = page_size.saturating_sub(reserved);
        if usable_size < 480 {
            return Err(CollectorError::Protocol(format!(
                "invalid SQLite usable page size {usable_size}"
            )));
        }

        let wal_overlay = load_wal_overlay_readonly(path, page_size);

        Ok(Self {
            file,
            file_size,
            page_size,
            usable_size,
            wal_overlay,
        })
    }

    fn read_page(&mut self, page_no: u32) -> Result<Vec<u8>, CollectorError> {
        if page_no == 0 {
            return Err(CollectorError::Protocol(
                "SQLite page 0 is invalid".to_string(),
            ));
        }
        if let Some(wal_page) = self.wal_overlay.get(&page_no) {
            return Ok(wal_page.clone());
        }
        let offset = u64::from(page_no - 1).saturating_mul(u64::from(self.page_size));
        if offset >= self.file_size {
            return Err(CollectorError::Protocol(format!(
                "SQLite page {page_no} out of file bounds"
            )));
        }
        self.file.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; self.page_size as usize];
        let to_read = (self.file_size - offset).min(u64::from(self.page_size)) as usize;
        self.file.read_exact(&mut buf[..to_read])?;
        Ok(buf)
    }

    fn read_user_tables(
        &mut self,
        truncated: &mut bool,
    ) -> Result<Vec<(String, u32)>, CollectorError> {
        let mut out = Vec::new();
        let mut visited = HashSet::new();
        let mut stack = vec![1u32];

        while let Some(page_no) = stack.pop() {
            if !visited.insert(page_no) {
                continue;
            }
            if visited.len() > MAX_SQLITE_PAGES_VISITED {
                *truncated = true;
                break;
            }
            let page = self.read_page(page_no)?;
            let header_off = if page_no == 1 { 100usize } else { 0usize };
            if page.len() < header_off + 8 {
                continue;
            }
            let page_type = page[header_off];
            let cell_count =
                u16::from_be_bytes([page[header_off + 3], page[header_off + 4]]) as usize;

            match page_type {
                0x05 => {
                    // Table B-tree interior page.
                    if page.len() < header_off + 12 {
                        continue;
                    }
                    let right_most = u32::from_be_bytes([
                        page[header_off + 8],
                        page[header_off + 9],
                        page[header_off + 10],
                        page[header_off + 11],
                    ]);
                    if right_most > 0 {
                        stack.push(right_most);
                    }
                    let ptr_base = header_off + 12;
                    for i in (0..cell_count).rev() {
                        let ptr_off = ptr_base + i * 2;
                        if ptr_off + 2 > page.len() {
                            break;
                        }
                        let cell_off =
                            u16::from_be_bytes([page[ptr_off], page[ptr_off + 1]]) as usize;
                        if cell_off + 4 <= page.len() {
                            let child = u32::from_be_bytes([
                                page[cell_off],
                                page[cell_off + 1],
                                page[cell_off + 2],
                                page[cell_off + 3],
                            ]);
                            if child > 0 {
                                stack.push(child);
                            }
                        }
                    }
                }
                0x0D => {
                    // Table B-tree leaf page.
                    let ptr_base = header_off + 8;
                    for i in 0..cell_count {
                        let ptr_off = ptr_base + i * 2;
                        if ptr_off + 2 > page.len() {
                            break;
                        }
                        let cell_off =
                            u16::from_be_bytes([page[ptr_off], page[ptr_off + 1]]) as usize;
                        if let Some((obj_type, name, rootpage)) =
                            self.parse_schema_leaf_cell(&page, cell_off)
                            && obj_type == "table"
                            && !name.starts_with("sqlite_")
                        {
                            out.push((name, rootpage));
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(out)
    }

    fn parse_schema_leaf_cell(
        &mut self,
        page: &[u8],
        cell_off: usize,
    ) -> Option<(String, String, u32)> {
        if cell_off >= page.len() {
            return None;
        }
        let (payload_len_u64, n1) = read_varint(&page[cell_off..])?;
        let (_, n2) = read_varint(&page[cell_off + n1..])?;
        let payload_start = cell_off + n1 + n2;
        let payload_len = usize::try_from(payload_len_u64).ok()?;

        // Compute local payload size per SQLite B-tree leaf table cell formula.
        let usable = self.usable_size as usize;
        let max_local = usable.saturating_sub(35);
        let min_local = ((usable.saturating_sub(12)) * 32 / 255).saturating_sub(23);
        let local_len = if payload_len <= max_local {
            payload_len
        } else {
            let k = min_local + ((payload_len - min_local) % usable.saturating_sub(4));
            if k <= max_local { k } else { min_local }
        };

        if payload_start + local_len > page.len() {
            return None;
        }

        let mut payload = Vec::with_capacity(payload_len.min(4096));
        payload.extend_from_slice(&page[payload_start..payload_start + local_len]);

        // Follow overflow pages only if needed to read the first 4 schema columns.
        if payload_len > local_len && payload_start + local_len + 4 <= page.len() {
            let mut next_overflow = u32::from_be_bytes([
                page[payload_start + local_len],
                page[payload_start + local_len + 1],
                page[payload_start + local_len + 2],
                page[payload_start + local_len + 3],
            ]);
            let mut hops = 0usize;
            while next_overflow != 0 && payload.len() < payload_len.min(4096) && hops < 16 {
                hops += 1;
                let Ok(ov_page) = self.read_page(next_overflow) else {
                    break;
                };
                if ov_page.len() < 4 {
                    break;
                }
                next_overflow =
                    u32::from_be_bytes([ov_page[0], ov_page[1], ov_page[2], ov_page[3]]);
                let avail = (usable.saturating_sub(4)).min(ov_page.len() - 4);
                let remaining = payload_len.min(4096).saturating_sub(payload.len());
                let take = avail.min(remaining);
                payload.extend_from_slice(&ov_page[4..4 + take]);
            }
        }

        parse_schema_record(&payload)
    }

    fn count_btree_rows(
        &mut self,
        root_page: u32,
        page_budget: &mut usize,
        truncated: &mut bool,
    ) -> Result<u64, CollectorError> {
        let mut rows: u64 = 0;
        let mut visited = HashSet::new();
        let mut stack = vec![root_page];

        while let Some(page_no) = stack.pop() {
            if !visited.insert(page_no) {
                continue;
            }
            if *page_budget == 0 {
                *truncated = true;
                break;
            }
            *page_budget -= 1;

            let page = self.read_page(page_no)?;
            let header_off = if page_no == 1 { 100usize } else { 0usize };
            if page.len() < header_off + 8 {
                continue;
            }
            let page_type = page[header_off];
            let cell_count =
                u16::from_be_bytes([page[header_off + 3], page[header_off + 4]]) as usize;

            match page_type {
                // Table leaf (0x0D) or WITHOUT ROWID index leaf (0x0A).
                0x0D | 0x0A => {
                    rows = rows.saturating_add(cell_count as u64);
                }
                // Table interior (0x05) or WITHOUT ROWID index interior (0x02).
                0x05 | 0x02 => {
                    if page_type == 0x02 {
                        // Index interior cells themselves store rows in WITHOUT ROWID tables.
                        rows = rows.saturating_add(cell_count as u64);
                    }
                    if page.len() < header_off + 12 {
                        continue;
                    }
                    let right_most = u32::from_be_bytes([
                        page[header_off + 8],
                        page[header_off + 9],
                        page[header_off + 10],
                        page[header_off + 11],
                    ]);
                    if right_most > 0 {
                        stack.push(right_most);
                    }
                    let ptr_base = header_off + 12;
                    for i in 0..cell_count {
                        let ptr_off = ptr_base + i * 2;
                        if ptr_off + 2 > page.len() {
                            break;
                        }
                        let cell_off =
                            u16::from_be_bytes([page[ptr_off], page[ptr_off + 1]]) as usize;
                        if cell_off + 4 <= page.len() {
                            let child = u32::from_be_bytes([
                                page[cell_off],
                                page[cell_off + 1],
                                page[cell_off + 2],
                                page[cell_off + 3],
                            ]);
                            if child > 0 {
                                stack.push(child);
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(rows)
    }
}

/// Parses the first 4 columns (`type`, `name`, `tbl_name`, `rootpage`) of a
/// `sqlite_schema` record.
fn parse_schema_record(payload: &[u8]) -> Option<(String, String, u32)> {
    let (header_len_u64, mut hdr_pos) = read_varint(payload)?;
    let header_len = usize::try_from(header_len_u64).ok()?;
    if header_len > payload.len() || header_len < hdr_pos {
        return None;
    }

    let mut serial_types = Vec::with_capacity(5);
    while hdr_pos < header_len && serial_types.len() < 4 {
        let (st, n) = read_varint(&payload[hdr_pos..header_len])?;
        serial_types.push(st);
        hdr_pos += n;
    }
    if serial_types.len() < 4 {
        return None;
    }

    let mut val_pos = header_len;
    let mut obj_type: Option<String> = None;
    let mut name: Option<String> = None;
    let mut rootpage: Option<u32> = None;

    for (col_idx, &st) in serial_types.iter().enumerate() {
        let val_len = serial_type_len(st)?;
        if val_pos + val_len > payload.len() {
            return None;
        }
        let slice = &payload[val_pos..val_pos + val_len];
        val_pos += val_len;

        match col_idx {
            0 => {
                if st >= 13 && st % 2 == 1 {
                    obj_type = Some(String::from_utf8_lossy(slice).into_owned());
                }
            }
            1 => {
                if st >= 13 && st % 2 == 1 {
                    name = Some(String::from_utf8_lossy(slice).into_owned());
                }
            }
            2 => {} // tbl_name (same as name for type == "table")
            3 => {
                let int_val = decode_sqlite_int(st, slice)?;
                rootpage = u32::try_from(int_val).ok();
            }
            _ => break,
        }
    }

    Some((obj_type?, name?, rootpage?))
}

fn serial_type_len(st: u64) -> Option<usize> {
    match st {
        0 => Some(0),
        1 => Some(1),
        2 => Some(2),
        3 => Some(3),
        4 => Some(4),
        5 => Some(6),
        6 => Some(8),
        7 => Some(8),
        8 | 9 => Some(0),
        10 | 11 => None,
        n if n >= 12 && n % 2 == 0 => usize::try_from((n - 12) / 2).ok(),
        n if n >= 13 && n % 2 == 1 => usize::try_from((n - 13) / 2).ok(),
        _ => None,
    }
}

fn decode_sqlite_int(st: u64, bytes: &[u8]) -> Option<i64> {
    match st {
        8 => Some(0),
        9 => Some(1),
        1..=6 => {
            if bytes.is_empty() || bytes.len() > 8 {
                return None;
            }
            let sign_ext = if bytes[0] & 0x80 != 0 { 0xFFu8 } else { 0x00u8 };
            let mut full = [sign_ext; 8];
            let start = 8 - bytes.len();
            full[start..].copy_from_slice(bytes);
            Some(i64::from_be_bytes(full))
        }
        _ => None,
    }
}

/// Reads a big-endian SQLite 1..=9-byte varint.
fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut val: u64 = 0;
    for (i, &b) in buf.iter().take(9).enumerate() {
        if i == 8 {
            val = (val << 8) | u64::from(b);
            return Some((val, 9));
        }
        val = (val << 7) | u64::from(b & 0x7F);
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
    }
    None
}

/// Strictly read-only loader for committed frames in a sibling `<db>-wal` file.
/// Never creates or modifies any file on disk.
fn load_wal_overlay_readonly(db_path: &Path, expected_page_size: u32) -> HashMap<u32, Vec<u8>> {
    let mut wal_os = OsString::from(db_path.as_os_str());
    wal_os.push("-wal");
    let wal_path = PathBuf::from(wal_os);

    if check_path(&wal_path).is_err() {
        return HashMap::new();
    }
    let Ok(sym_meta) = fs::symlink_metadata(&wal_path) else {
        return HashMap::new();
    };
    if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
        return HashMap::new();
    }
    if let Ok(canon) = fs::canonicalize(&wal_path)
        && check_path(&canon).is_err()
    {
        return HashMap::new();
    }

    let Ok(file) = File::open(&wal_path) else {
        return HashMap::new();
    };
    let wal_hint = file
        .metadata()
        .map_or(0usize, |m| (m.len() as usize).min(MAX_WAL_OVERLAY_BYTES));
    let mut data = Vec::with_capacity(wal_hint);
    if file
        .take((MAX_WAL_OVERLAY_BYTES + 1) as u64)
        .read_to_end(&mut data)
        .is_err()
        || data.len() < 32
        || data.len() > MAX_WAL_OVERLAY_BYTES
    {
        return HashMap::new();
    }

    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let big_endian_cksum = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        _ => return HashMap::new(),
    };
    let wal_page_size = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    if wal_page_size != expected_page_size {
        return HashMap::new();
    }

    let salt1 = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
    let salt2 = u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
    let hdr_s0 = u32::from_be_bytes([data[24], data[25], data[26], data[27]]);
    let hdr_s1 = u32::from_be_bytes([data[28], data[29], data[30], data[31]]);

    let (calc_s0, calc_s1) = wal_checksum(&data[..24], (0, 0), big_endian_cksum);
    if (calc_s0, calc_s1) != (hdr_s0, hdr_s1) {
        return HashMap::new();
    }

    let frame_size = 24usize + (expected_page_size as usize);
    let mut pos = 32usize;
    let mut running_cksum = (hdr_s0, hdr_s1);
    let mut committed: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut pending: Vec<(u32, Vec<u8>)> = Vec::new();

    while pos + frame_size <= data.len() {
        let frame_hdr = &data[pos..pos + 24];
        let page_bytes = &data[pos + 24..pos + frame_size];
        pos += frame_size;

        let page_no = u32::from_be_bytes([frame_hdr[0], frame_hdr[1], frame_hdr[2], frame_hdr[3]]);
        let db_size_after_commit =
            u32::from_be_bytes([frame_hdr[4], frame_hdr[5], frame_hdr[6], frame_hdr[7]]);
        let f_salt1 =
            u32::from_be_bytes([frame_hdr[8], frame_hdr[9], frame_hdr[10], frame_hdr[11]]);
        let f_salt2 =
            u32::from_be_bytes([frame_hdr[12], frame_hdr[13], frame_hdr[14], frame_hdr[15]]);
        let f_s0 = u32::from_be_bytes([frame_hdr[16], frame_hdr[17], frame_hdr[18], frame_hdr[19]]);
        let f_s1 = u32::from_be_bytes([frame_hdr[20], frame_hdr[21], frame_hdr[22], frame_hdr[23]]);

        if f_salt1 != salt1 || f_salt2 != salt2 || page_no == 0 {
            break;
        }

        let after_hdr = wal_checksum(&frame_hdr[..8], running_cksum, big_endian_cksum);
        let after_page = wal_checksum(page_bytes, after_hdr, big_endian_cksum);
        if after_page != (f_s0, f_s1) {
            break;
        }
        running_cksum = after_page;

        pending.push((page_no, page_bytes.to_vec()));
        if db_size_after_commit > 0 {
            for (pg, bytes) in pending.drain(..) {
                committed.insert(pg, bytes);
            }
            // Discard any pages beyond the new truncated DB size.
            committed.retain(|&pg, _| pg <= db_size_after_commit);
        }
    }

    committed
}

fn wal_checksum(data: &[u8], initial: (u32, u32), big_endian: bool) -> (u32, u32) {
    let (mut s0, mut s1) = initial;
    for chunk in data.chunks_exact(8) {
        let w0 = if big_endian {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        };
        let w1 = if big_endian {
            u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]])
        } else {
            u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]])
        };
        s0 = s0.wrapping_add(w0).wrapping_add(s1);
        s1 = s1.wrapping_add(w1).wrapping_add(s0);
    }
    (s0, s1)
}
