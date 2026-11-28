//! Active TCP/UDP socket collector via Win32 IP Helper (`GetExtendedTcpTable` /
//! `GetExtendedUdpTable`).
//!
//! Strictly excludes any socket owned by an ADR-006 protected process PID.

use std::collections::HashSet;
#[cfg(windows)]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use appsnap_core::{CollectorError, MAX_NETWORK_ENTRIES, SocketEntry};

use crate::process::denied_process_pids;

/// Filters, deduplicates, deterministically sorts (listening sockets first), and
/// caps `entries` to `MAX_NETWORK_ENTRIES`, always excluding `denied_pids`.
#[must_use]
pub fn filter_sockets(
    entries: Vec<SocketEntry>,
    allowed_pids: Option<&HashSet<u32>>,
    denied_pids: &HashSet<u32>,
) -> Vec<SocketEntry> {
    let mut seen: HashSet<(String, String, String, Option<String>, u32)> = HashSet::new();
    let mut out: Vec<SocketEntry> = entries
        .into_iter()
        .filter(|e| {
            if denied_pids.contains(&e.pid) {
                return false;
            }
            if let Some(allowed) = allowed_pids
                && !allowed.contains(&e.pid)
            {
                return false;
            }
            seen.insert((
                e.proto.clone(),
                e.state.clone(),
                e.local.clone(),
                e.remote.clone(),
                e.pid,
            ))
        })
        .collect();

    out.sort_by(|a, b| {
        let a_rank = socket_sort_rank(a);
        let b_rank = socket_sort_rank(b);
        (a_rank, &a.proto, &a.local, &a.remote, a.pid)
            .cmp(&(b_rank, &b.proto, &b.local, &b.remote, b.pid))
    });

    if out.len() > MAX_NETWORK_ENTRIES {
        out.truncate(MAX_NETWORK_ENTRIES);
    }
    out
}

fn socket_sort_rank(entry: &SocketEntry) -> u8 {
    if entry.is_listening() {
        0
    } else if entry.state.eq_ignore_ascii_case("established") {
        1
    } else if entry.state.eq_ignore_ascii_case("bound") {
        2
    } else {
        3
    }
}

/// Collects active IPv4 & IPv6 TCP/UDP sockets owned by any PID in `target_pids`,
/// always excluding ADR-006 protected PIDs.
pub fn collect_sockets_for_pids(target_pids: &[u32]) -> Result<Vec<SocketEntry>, CollectorError> {
    if target_pids.is_empty() {
        return Ok(Vec::new());
    }
    let denied = denied_process_pids();
    let allowed: HashSet<u32> = target_pids
        .iter()
        .copied()
        .filter(|pid| !denied.contains(pid))
        .collect();
    if allowed.is_empty() {
        return Ok(Vec::new());
    }

    let raw = platform::query_all_sockets()?;
    Ok(filter_sockets(raw, Some(&allowed), &denied))
}

/// Collects all active IPv4 & IPv6 TCP/UDP sockets on the host, excluding any
/// socket owned by an ADR-006 protected process.
pub fn collect_all_sockets_filtered() -> Result<Vec<SocketEntry>, CollectorError> {
    let denied = denied_process_pids();
    let raw = platform::query_all_sockets()?;
    Ok(filter_sockets(raw, None, &denied))
}

/// Merges independent IPv4/IPv6 TCP & UDP socket table query results, degrading
/// IPv6 failures gracefully when IPv4 succeeds (and vice versa).
///
/// Only returns an error when every protocol table query fails.
pub fn merge_socket_query_results(
    tcp4: Result<Vec<SocketEntry>, CollectorError>,
    udp4: Result<Vec<SocketEntry>, CollectorError>,
    tcp6: Result<Vec<SocketEntry>, CollectorError>,
    udp6: Result<Vec<SocketEntry>, CollectorError>,
) -> Result<Vec<SocketEntry>, CollectorError> {
    let mut out = Vec::new();
    let mut any_ok = false;
    let mut first_err: Option<CollectorError> = None;

    for res in [tcp4, udp4, tcp6, udp6] {
        match res {
            Ok(entries) => {
                any_ok = true;
                out.extend(entries);
            }
            Err(err) => {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }

    if any_ok {
        Ok(out)
    } else {
        Err(first_err.unwrap_or_else(|| CollectorError::Other("socket query failed".to_string())))
    }
}

#[cfg(windows)]
fn format_v4_endpoint(raw_addr: u32, raw_port: u32) -> String {
    let ip = Ipv4Addr::from(raw_addr.to_ne_bytes());
    let port = u16::from_be((raw_port & 0xFFFF) as u16);
    SocketAddr::new(IpAddr::V4(ip), port).to_string()
}

#[cfg(windows)]
fn format_v6_endpoint(raw_addr: [u8; 16], raw_port: u32) -> String {
    let ip = Ipv6Addr::from(raw_addr);
    let port = u16::from_be((raw_port & 0xFFFF) as u16);
    SocketAddr::new(IpAddr::V6(ip), port).to_string()
}

#[cfg(windows)]
fn map_tcp_state(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    const MAX_TABLE_BYTES: usize = 32 * 1024 * 1024;

    pub(super) fn query_all_sockets() -> Result<Vec<SocketEntry>, CollectorError> {
        let mut tcp4_out = Vec::new();
        let tcp4 = query_tcp4(&mut tcp4_out).map(|()| tcp4_out);
        let mut udp4_out = Vec::new();
        let udp4 = query_udp4(&mut udp4_out).map(|()| udp4_out);
        let mut tcp6_out = Vec::new();
        let tcp6 = query_tcp6(&mut tcp6_out).map(|()| tcp6_out);
        let mut udp6_out = Vec::new();
        let udp6 = query_udp6(&mut udp6_out).map(|()| udp6_out);
        merge_socket_query_results(tcp4, udp4, tcp6, udp6)
    }

    fn fetch_table_bytes<F>(mut call: F, label: &str) -> Result<Vec<u64>, CollectorError>
    where
        F: FnMut(Option<*mut c_void>, *mut u32) -> u32,
    {
        let mut size: u32 = 0;
        let initial = call(None, &mut size);
        if initial != ERROR_INSUFFICIENT_BUFFER.0 && initial != NO_ERROR.0 {
            return Err(CollectorError::Other(format!(
                "{label} sizing query failed with win32 error {initial}"
            )));
        }
        if size == 0 {
            return Ok(Vec::new());
        }

        for _ in 0..4 {
            let needed = (size as usize).min(MAX_TABLE_BYTES);
            let words = needed.div_ceil(size_of::<u64>());
            let mut buf = vec![0u64; words];
            let mut cap = (buf.len() * size_of::<u64>()) as u32;
            let code = call(Some(buf.as_mut_ptr().cast::<c_void>()), &mut cap);
            if code == NO_ERROR.0 {
                return Ok(buf);
            }
            if code == ERROR_INSUFFICIENT_BUFFER.0 && (cap as usize) <= MAX_TABLE_BYTES {
                size = cap.saturating_add(4096);
                continue;
            }
            return Err(CollectorError::Other(format!(
                "{label} failed with win32 error {code}"
            )));
        }

        Err(CollectorError::Other(format!(
            "{label} exceeded buffer resize attempts"
        )))
    }

    fn query_tcp4(out: &mut Vec<SocketEntry>) -> Result<(), CollectorError> {
        let buf = fetch_table_bytes(
            |ptr, size| unsafe {
                GetExtendedTcpTable(
                    ptr,
                    size,
                    false,
                    u32::from(AF_INET.0),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            },
            "GetExtendedTcpTable(AF_INET)",
        )?;
        if buf.is_empty() {
            return Ok(());
        }

        let byte_len = buf.len() * size_of::<u64>();
        let base = buf.as_ptr().cast::<u8>();
        if byte_len < size_of::<u32>() {
            return Ok(());
        }
        // SAFETY: `buf` is 8-byte aligned and starts with `dwNumEntries: u32`.
        let count = unsafe { *(base.cast::<u32>()) } as usize;
        let row_size = size_of::<MIB_TCPROW_OWNER_PID>();
        let rows_offset = size_of::<u32>();
        let max_rows = byte_len.saturating_sub(rows_offset) / row_size;
        let rows_to_read = count.min(max_rows);

        for i in 0..rows_to_read {
            // SAFETY: Bounds verified by `max_rows`; `read_unaligned` handles 4-byte offset.
            let row = unsafe {
                base.add(rows_offset + i * row_size)
                    .cast::<MIB_TCPROW_OWNER_PID>()
                    .read_unaligned()
            };
            let state = map_tcp_state(row.dwState);
            let local = format_v4_endpoint(row.dwLocalAddr, row.dwLocalPort);
            let remote = if state == "LISTEN" {
                None
            } else {
                Some(format_v4_endpoint(row.dwRemoteAddr, row.dwRemotePort))
            };
            out.push(SocketEntry {
                proto: "tcp".to_string(),
                state: state.to_string(),
                local,
                remote,
                pid: row.dwOwningPid,
            });
        }
        Ok(())
    }

    fn query_tcp6(out: &mut Vec<SocketEntry>) -> Result<(), CollectorError> {
        let buf = fetch_table_bytes(
            |ptr, size| unsafe {
                GetExtendedTcpTable(
                    ptr,
                    size,
                    false,
                    u32::from(AF_INET6.0),
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            },
            "GetExtendedTcpTable(AF_INET6)",
        )?;
        if buf.is_empty() {
            return Ok(());
        }

        let byte_len = buf.len() * size_of::<u64>();
        let base = buf.as_ptr().cast::<u8>();
        if byte_len < size_of::<u32>() {
            return Ok(());
        }
        // SAFETY: `buf` is 8-byte aligned and starts with `dwNumEntries: u32`.
        let count = unsafe { *(base.cast::<u32>()) } as usize;
        let row_size = size_of::<MIB_TCP6ROW_OWNER_PID>();
        let rows_offset = size_of::<u32>();
        let max_rows = byte_len.saturating_sub(rows_offset) / row_size;
        let rows_to_read = count.min(max_rows);

        for i in 0..rows_to_read {
            // SAFETY: Bounds verified by `max_rows`; `read_unaligned` handles struct offset.
            let row = unsafe {
                base.add(rows_offset + i * row_size)
                    .cast::<MIB_TCP6ROW_OWNER_PID>()
                    .read_unaligned()
            };
            let state = map_tcp_state(row.dwState);
            let local = format_v6_endpoint(row.ucLocalAddr, row.dwLocalPort);
            let remote = if state == "LISTEN" {
                None
            } else {
                Some(format_v6_endpoint(row.ucRemoteAddr, row.dwRemotePort))
            };
            out.push(SocketEntry {
                proto: "tcp6".to_string(),
                state: state.to_string(),
                local,
                remote,
                pid: row.dwOwningPid,
            });
        }
        Ok(())
    }

    fn query_udp4(out: &mut Vec<SocketEntry>) -> Result<(), CollectorError> {
        let buf = fetch_table_bytes(
            |ptr, size| unsafe {
                GetExtendedUdpTable(
                    ptr,
                    size,
                    false,
                    u32::from(AF_INET.0),
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            },
            "GetExtendedUdpTable(AF_INET)",
        )?;
        if buf.is_empty() {
            return Ok(());
        }

        let byte_len = buf.len() * size_of::<u64>();
        let base = buf.as_ptr().cast::<u8>();
        if byte_len < size_of::<u32>() {
            return Ok(());
        }
        // SAFETY: `buf` starts with `dwNumEntries: u32`.
        let count = unsafe { *(base.cast::<u32>()) } as usize;
        let row_size = size_of::<MIB_UDPROW_OWNER_PID>();
        let rows_offset = size_of::<u32>();
        let max_rows = byte_len.saturating_sub(rows_offset) / row_size;
        let rows_to_read = count.min(max_rows);

        for i in 0..rows_to_read {
            // SAFETY: Bounds verified by `max_rows`.
            let row = unsafe {
                base.add(rows_offset + i * row_size)
                    .cast::<MIB_UDPROW_OWNER_PID>()
                    .read_unaligned()
            };
            out.push(SocketEntry {
                proto: "udp".to_string(),
                state: "BOUND".to_string(),
                local: format_v4_endpoint(row.dwLocalAddr, row.dwLocalPort),
                remote: None,
                pid: row.dwOwningPid,
            });
        }
        Ok(())
    }

    fn query_udp6(out: &mut Vec<SocketEntry>) -> Result<(), CollectorError> {
        let buf = fetch_table_bytes(
            |ptr, size| unsafe {
                GetExtendedUdpTable(
                    ptr,
                    size,
                    false,
                    u32::from(AF_INET6.0),
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            },
            "GetExtendedUdpTable(AF_INET6)",
        )?;
        if buf.is_empty() {
            return Ok(());
        }

        let byte_len = buf.len() * size_of::<u64>();
        let base = buf.as_ptr().cast::<u8>();
        if byte_len < size_of::<u32>() {
            return Ok(());
        }
        // SAFETY: `buf` starts with `dwNumEntries: u32`.
        let count = unsafe { *(base.cast::<u32>()) } as usize;
        let row_size = size_of::<MIB_UDP6ROW_OWNER_PID>();
        let rows_offset = size_of::<u32>();
        let max_rows = byte_len.saturating_sub(rows_offset) / row_size;
        let rows_to_read = count.min(max_rows);

        for i in 0..rows_to_read {
            // SAFETY: Bounds verified by `max_rows`.
            let row = unsafe {
                base.add(rows_offset + i * row_size)
                    .cast::<MIB_UDP6ROW_OWNER_PID>()
                    .read_unaligned()
            };
            out.push(SocketEntry {
                proto: "udp6".to_string(),
                state: "BOUND".to_string(),
                local: format_v6_endpoint(row.ucLocalAddr, row.dwLocalPort),
                remote: None,
                pid: row.dwOwningPid,
            });
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub(super) fn query_all_sockets() -> Result<Vec<SocketEntry>, CollectorError> {
        Err(CollectorError::Unsupported(
            "IP Helper socket inspection is only supported on Windows".to_string(),
        ))
    }
}
