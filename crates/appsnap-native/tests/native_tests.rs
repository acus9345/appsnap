//! Unit, fixture, and safe Windows smoke tests for `appsnap-native` (S3).

use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
#[cfg(windows)]
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(windows)]
use appsnap_core::denylist::is_denied_descriptor;
use appsnap_core::{
    CaptureOptions, CollectorError, LogLevel, Snapshot, SocketEntry, StorageKind, TargetMeta,
    run_collectors,
};
#[cfg(windows)]
use appsnap_core::{RenderOptions, SectionMask, render_text};
use appsnap_native::NativeCollector;
use appsnap_native::logs::{
    ChildLogBuffer, DEFAULT_LOG_TAIL_BYTES, collect_log_files_incremental, parse_log_line,
    read_log_file_incremental, spawn_managed_child_with_sinks, tail_log_file,
};
#[cfg(windows)]
use appsnap_native::network::{collect_all_sockets_filtered, collect_sockets_for_pids};
use appsnap_native::network::{filter_sockets, merge_socket_query_results};
use appsnap_native::process::{
    MAX_WINDOW_TITLE_CHARS, NativeTargetQuery, ProcessInfo, ResolvedNativeTarget,
    cdp_endpoint_from_cmdline, clamp_window_text_len, extract_remote_debugging_port,
    is_headless_enum_windows_error, resolve_native_target,
};
#[cfg(windows)]
use appsnap_native::process::{denied_process_pids, discover_native_targets, inspect_process};
use appsnap_native::sqlite::{MAX_WAL_OVERLAY_BYTES, inspect_sqlite_readonly, is_sqlite_file};
use appsnap_native::storage::scan_storage_dirs;
use appsnap_native::uia::{
    collect_window_ui, is_empty_layout_wrapper, map_control_type_id, should_skip_chrome_node,
    try_acquire_worker_slot,
};
use tempfile::tempdir;

// ---------------------------------------------------------------------------
// 1. ADR-006 Denylist Enforcement
// ---------------------------------------------------------------------------

#[test]
fn adr006_refuses_denied_targets_and_paths() {
    for bad in [
        "sing-box.exe",
        "singbox-watch",
        "proxy-tray.exe",
        r"C:\Users\User\Tools\sing-box\sing-box.exe",
        r"C:\Users\User\Tools\singbox-watch\watch.log",
    ] {
        let err = resolve_native_target(&NativeTargetQuery::Auto(bad.to_string()))
            .expect_err("ADR-006 target must be refused");
        assert!(
            matches!(err, CollectorError::DeniedTarget { .. }),
            "expected DeniedTarget for `{bad}`, got {err:?}"
        );
    }

    let denied_log = PathBuf::from(r"C:\Users\User\Tools\sing-box\proxy.log");
    let err = tail_log_file(&denied_log, 50, 4096).expect_err("denied log must be refused");
    assert!(matches!(err, CollectorError::DeniedTarget { .. }));

    let denied_dir = PathBuf::from(r"C:\Users\User\Tools\singbox-watch");
    let err =
        scan_storage_dirs(&[denied_dir], 100).expect_err("denied storage dir must be refused");
    assert!(matches!(err, CollectorError::DeniedTarget { .. }));

    let denied_db = PathBuf::from(r"C:\Users\User\Tools\sing-box\cache.db");
    let err = inspect_sqlite_readonly(&denied_db).expect_err("denied sqlite path must be refused");
    assert!(matches!(err, CollectorError::DeniedTarget { .. }));

    let buf = ChildLogBuffer::new(16);
    let err = spawn_managed_child_with_sinks("sing-box.exe", &[], None, None, buf.clone())
        .err()
        .expect("spawning denied binary must be refused");
    assert!(matches!(err, CollectorError::DeniedTarget { .. }));

    let err = spawn_managed_child_with_sinks(
        "cmd.exe",
        &[
            "/C".to_string(),
            r"type C:\Users\User\Tools\sing-box\config.json".to_string(),
        ],
        None,
        None,
        buf,
    )
    .err()
    .expect("spawning command referencing denied path must be refused");
    assert!(matches!(err, CollectorError::DeniedTarget { .. }));
}

#[test]
fn adr006_collector_refuses_denied_label_via_run_collectors() {
    let collector = NativeCollector::for_logs_and_storage("proxy-tray.exe");
    let mut snap = Snapshot::new(
        TargetMeta {
            label: "benign".to_string(),
            ..Default::default()
        },
        "2026-11-28T00:00:00Z",
    );
    let opts = CaptureOptions::default();
    let err = run_collectors(&[&collector], &opts, &mut snap)
        .expect_err("collector with denied target must fail");
    assert!(matches!(err, CollectorError::DeniedTarget { .. }));
}

// ---------------------------------------------------------------------------
// 2. --remote-debugging-port Extraction
// ---------------------------------------------------------------------------

#[test]
fn extracts_remote_debugging_port_variants() {
    assert_eq!(
        extract_remote_debugging_port(
            r#""C:\Program Files\MyApp\electron.exe" --remote-debugging-port=9222 --gpu-sandbox"#
        ),
        Some(9222)
    );
    assert_eq!(
        extract_remote_debugging_port("chrome.exe --remote-debugging-port 9333 --headless"),
        Some(9333)
    );
    assert_eq!(
        extract_remote_debugging_port(r#"app.exe "--remote-debugging-port=9444""#),
        Some(9444)
    );
    assert_eq!(
        extract_remote_debugging_port("app.exe --REMOTE-DEBUGGING-PORT=9555"),
        Some(9555)
    );
    assert_eq!(
        cdp_endpoint_from_cmdline("app.exe --remote-debugging-port=9229"),
        Some("http://127.0.0.1:9229".to_string())
    );

    // Invalid / disabled / missing cases.
    assert_eq!(
        extract_remote_debugging_port("app.exe --remote-debugging-port=0"),
        None
    );
    assert_eq!(
        extract_remote_debugging_port("app.exe --remote-debugging-port=70000"),
        None
    );
    assert_eq!(
        extract_remote_debugging_port("app.exe --remote-debugging-port=abc"),
        None
    );
    assert_eq!(
        extract_remote_debugging_port("app.exe --other-flag=9222"),
        None
    );
    assert_eq!(cdp_endpoint_from_cmdline("app.exe --no-cdp"), None);
}

// ---------------------------------------------------------------------------
// 3. Log File Tailer & ChildLogBuffer / ManagedChild
// ---------------------------------------------------------------------------

#[test]
fn log_parser_extracts_timestamp_and_severity() {
    let e1 = parse_log_line(
        "app.log",
        "2026-11-28T14:02:11.204Z ERROR Failed to reach database",
        LogLevel::Info,
    );
    assert_eq!(e1.timestamp.as_deref(), Some("2026-11-28T14:02:11.204Z"));
    assert_eq!(e1.level, LogLevel::Error);
    assert_eq!(e1.source, "app.log");
    assert!(e1.message.contains("Failed to reach database"));

    let e2 = parse_log_line("app.log", "[14:02:11.310] WARN Retry 1/3", LogLevel::Info);
    assert_eq!(e2.timestamp.as_deref(), Some("14:02:11.310"));
    assert_eq!(e2.level, LogLevel::Warn);

    let e3 = parse_log_line("stdout", "14:02:12.400 DEBUG verbose trace", LogLevel::Info);
    assert_eq!(e3.timestamp.as_deref(), Some("14:02:12.400"));
    assert_eq!(e3.level, LogLevel::Debug);

    let e4 = parse_log_line("stderr", "plain stderr notice", LogLevel::Warn);
    assert_eq!(e4.level, LogLevel::Warn);
}

#[test]
fn tail_log_file_bounds_bytes_and_lines_and_drops_partial_head() {
    let dir = tempdir().expect("tempdir");
    let log_path = dir.path().join("server.log");
    let mut content = String::new();
    for i in 1..=200 {
        content.push_str(&format!(
            "12:00:{:02}.000 INFO line number {i:03} padding-xxxxxxxxxxxxxxxxxxxx\n",
            i % 60
        ));
    }
    fs::write(&log_path, &content).expect("write log");

    // Tail only the last 512 bytes and at most 5 lines.
    let (entries, total_seen, truncated) = tail_log_file(&log_path, 5, 512).expect("tail");
    assert!(truncated, "sought mid-file must mark truncated");
    assert_eq!(entries.len(), 5);
    assert!(total_seen >= 5);
    assert!(
        entries
            .last()
            .expect("last")
            .message
            .contains("line number 200"),
        "must keep newest line"
    );
    // Ensure no line was truncated mid-prefix.
    for entry in &entries {
        assert!(entry.message.contains("line number"), "entry: {entry:?}");
    }
}

#[test]
fn child_log_buffer_evicts_oldest_and_tees_real_process() {
    let ring = ChildLogBuffer::new(3);
    for i in 1..=5 {
        ring.push_line("stdout", &format!("INFO msg-{i}"));
    }
    let (entries, total, truncated) = ring.snapshot_entries();
    assert_eq!(entries.len(), 3);
    assert_eq!(total, 5);
    assert!(truncated);
    assert!(entries[0].message.contains("msg-3"));
    assert!(entries[2].message.contains("msg-5"));

    // Real short-lived child process capturing + teeing stdout and stderr.
    #[derive(Clone, Default)]
    struct SharedSink(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let out_sink = SharedSink::default();
    let err_sink = SharedSink::default();
    let child_buf = ChildLogBuffer::new(32);

    let (prog, args) = if cfg!(windows) {
        (
            "cmd.exe",
            vec![
                "/C".to_string(),
                "echo stdout-hello-appsnap & echo ERROR stderr-boom-appsnap 1>&2".to_string(),
            ],
        )
    } else {
        (
            "sh",
            vec![
                "-c".to_string(),
                "echo stdout-hello-appsnap; echo ERROR stderr-boom-appsnap >&2".to_string(),
            ],
        )
    };

    let mut child = spawn_managed_child_with_sinks(
        prog,
        &args,
        Some(Box::new(out_sink.clone())),
        Some(Box::new(err_sink.clone())),
        child_buf.clone(),
    )
    .expect("spawn child");

    let status = child.wait().expect("wait child");
    assert!(status.success());

    let teed_out = String::from_utf8_lossy(&out_sink.0.lock().unwrap()).into_owned();
    let teed_err = String::from_utf8_lossy(&err_sink.0.lock().unwrap()).into_owned();
    assert!(
        teed_out.contains("stdout-hello-appsnap"),
        "stdout tee: {teed_out}"
    );
    assert!(
        teed_err.contains("stderr-boom-appsnap"),
        "stderr tee: {teed_err}"
    );

    let (captured, _, _) = child_buf.snapshot_entries();
    assert!(
        captured
            .iter()
            .any(|e| e.source == "stdout" && e.message.contains("stdout-hello-appsnap")),
        "captured stdout missing: {captured:?}"
    );
    assert!(
        captured.iter().any(|e| e.source == "stderr"
            && e.level == LogLevel::Error
            && e.message.contains("stderr-boom-appsnap")),
        "captured stderr error missing: {captured:?}"
    );
}

// ---------------------------------------------------------------------------
// 4. Socket Filtering & Live Win32 IP Helper Verification
// ---------------------------------------------------------------------------

#[test]
fn filter_sockets_excludes_denied_pids_and_sorts_listen_first() {
    let raw = vec![
        SocketEntry {
            proto: "tcp".into(),
            state: "ESTABLISHED".into(),
            local: "127.0.0.1:50000".into(),
            remote: Some("127.0.0.1:5432".into()),
            pid: 100,
        },
        SocketEntry {
            proto: "tcp".into(),
            state: "LISTEN".into(),
            local: "127.0.0.1:3000".into(),
            remote: None,
            pid: 100,
        },
        // Duplicate of listening socket.
        SocketEntry {
            proto: "tcp".into(),
            state: "LISTEN".into(),
            local: "127.0.0.1:3000".into(),
            remote: None,
            pid: 100,
        },
        // Denied ADR-006 PID (must be excluded even if listed in allowed).
        SocketEntry {
            proto: "tcp".into(),
            state: "LISTEN".into(),
            local: "127.0.0.1:7890".into(),
            remote: None,
            pid: 666,
        },
        // Unrelated PID.
        SocketEntry {
            proto: "udp".into(),
            state: "BOUND".into(),
            local: "0.0.0.0:5353".into(),
            remote: None,
            pid: 999,
        },
    ];

    let allowed: HashSet<u32> = [100, 666].into_iter().collect();
    let denied: HashSet<u32> = [666].into_iter().collect();

    let filtered = filter_sockets(raw, Some(&allowed), &denied);
    assert_eq!(filtered.len(), 2);
    assert_eq!(filtered[0].state, "LISTEN");
    assert_eq!(filtered[0].local, "127.0.0.1:3000");
    assert_eq!(filtered[1].state, "ESTABLISHED");
    assert!(filtered.iter().all(|s| s.pid == 100));
}

#[cfg(windows)]
#[test]
fn ip_helper_discovers_own_loopback_listener_and_excludes_denied() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let local_addr = listener.local_addr().expect("local addr").to_string();
    let my_pid = std::process::id();

    let sockets = collect_sockets_for_pids(&[my_pid]).expect("collect own sockets");
    assert!(
        sockets.iter().any(|s| s.proto == "tcp"
            && s.state == "LISTEN"
            && s.local == local_addr
            && s.pid == my_pid),
        "expected listening socket {local_addr} for pid {my_pid}, got {sockets:?}"
    );

    let denied = denied_process_pids();
    if !denied.is_empty() {
        let all_filtered = collect_all_sockets_filtered().expect("collect filtered sockets");
        assert!(
            all_filtered.iter().all(|s| !denied.contains(&s.pid)),
            "ADR-006 denied PIDs must never appear in filtered socket table"
        );
    }

    drop(listener);
}

// ---------------------------------------------------------------------------
// 5. Read-Only Storage Scanner & SQLite Inspector (Main DB + WAL + No Writes)
// ---------------------------------------------------------------------------

#[test]
fn sqlite_readonly_inspector_reads_tables_and_wal_without_mutating_disk() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("app.db");

    // Build a deterministic 4096-byte page SQLite 3 fixture:
    // - Page 1: sqlite_schema with 3 user tables:
    //   `users` (rootpage 2, 3 rows in a single leaf page)
    //   `orders` (rootpage 3, interior page -> page 4 (2 rows) + page 5 (3 rows) = 5 rows)
    //   `empty_tbl` (rootpage 6, 0 rows)
    //   plus internal `sqlite_sequence` (must be skipped).
    let db_bytes = build_fixture_sqlite_db();
    fs::write(&db_path, &db_bytes).expect("write fixture db");

    assert!(is_sqlite_file(&db_path));

    let summary = inspect_sqlite_readonly(&db_path).expect("inspect sqlite");
    assert_eq!(summary.page_size, 4096);
    assert!(!summary.wal_applied);
    assert!(!summary.truncated);
    assert_eq!(summary.tables.len(), 3);
    assert_eq!(summary.tables[0].name, "empty_tbl");
    assert_eq!(summary.tables[0].row_count, 0);
    assert_eq!(summary.tables[1].name, "orders");
    assert_eq!(summary.tables[1].row_count, 5);
    assert_eq!(summary.tables[2].name, "users");
    assert_eq!(summary.tables[2].row_count, 3);

    // Strictly read-only guarantee: zero WAL/SHM/journal sidecars created and
    // DB bytes 100% unchanged.
    assert!(!dir.path().join("app.db-wal").exists());
    assert!(!dir.path().join("app.db-shm").exists());
    assert!(!dir.path().join("app.db-journal").exists());
    assert_eq!(fs::read(&db_path).expect("re-read db"), db_bytes);

    // Now write a valid sibling `-wal` file with:
    //  - Frame 1 (committed, db_size=6): replaces page 2 (`users`) with 6 rows.
    //  - Frame 2 (uncommitted, db_size=0): replaces page 2 (`users`) with 99 rows (must be ignored!).
    let wal_path = dir.path().join("app.db-wal");
    let wal_bytes = build_fixture_wal(&[
        (2, build_leaf_table_page(6), 6),
        (2, build_leaf_table_page(99), 0),
    ]);
    fs::write(&wal_path, &wal_bytes).expect("write wal");

    let summary_wal = inspect_sqlite_readonly(&db_path).expect("inspect sqlite with wal");
    assert!(summary_wal.wal_applied);
    let users = summary_wal
        .tables
        .iter()
        .find(|t| t.name == "users")
        .expect("users table");
    assert_eq!(
        users.row_count, 6,
        "must reflect committed WAL frame and ignore uncommitted frame"
    );
    assert!(
        !dir.path().join("app.db-shm").exists(),
        "must never create -shm"
    );
    assert_eq!(
        fs::read(&wal_path).expect("re-read wal"),
        wal_bytes,
        "must never mutate -wal"
    );
}

#[test]
fn storage_dir_scanner_inspects_sqlite_files_and_skips_denied_subdirs() {
    let dir = tempdir().expect("tempdir");
    let app_data = dir.path().join("appdata");
    fs::create_dir_all(app_data.join("sub")).expect("mkdir");
    fs::write(app_data.join("settings.json"), r#"{"theme":"dark"}"#).expect("write json");
    fs::write(
        app_data.join("sub").join("state.sqlite"),
        build_fixture_sqlite_db(),
    )
    .expect("write db");

    // Nested ADR-006 path inside storage dir must be skipped silently.
    let denied_nested = app_data.join("Tools").join("sing-box");
    fs::create_dir_all(&denied_nested).expect("mkdir denied");
    fs::write(denied_nested.join("config.json"), r#"{"secret":"nope"}"#).expect("write denied");

    let (items, total, truncated) =
        scan_storage_dirs(std::slice::from_ref(&app_data), 100).expect("scan");
    assert!(!truncated);
    assert_eq!(total, 2);
    assert!(
        items
            .iter()
            .all(|i| !i.key.to_ascii_lowercase().contains("sing-box"))
    );

    let sql_item = items
        .iter()
        .find(|i| i.kind == StorageKind::SqliteTable)
        .expect("sqlite item");
    assert_eq!(sql_item.key, "sub/state.sqlite");
    assert_eq!(sql_item.value, "empty_tbl(0), orders(5), users(3)");

    let file_item = items
        .iter()
        .find(|i| i.kind == StorageKind::File)
        .expect("file item");
    assert_eq!(file_item.key, "settings.json");
}

// ---------------------------------------------------------------------------
// 6. UIA Helpers, Safe Smoke Test & Full NativeCollector Pipeline
// ---------------------------------------------------------------------------

#[test]
fn uia_helpers_map_roles_and_filter_window_chrome() {
    assert_eq!(map_control_type_id(50000), "button");
    assert_eq!(map_control_type_id(50004), "input");
    assert_eq!(map_control_type_id(50005), "link");
    assert_eq!(map_control_type_id(50017), "status");
    assert_eq!(map_control_type_id(50037), "titlebar");

    assert!(should_skip_chrome_node(50037, "Title Bar", 0));
    assert!(should_skip_chrome_node(50010, "System", 0));
    assert!(!should_skip_chrome_node(50010, "Application", 0));
    assert!(!should_skip_chrome_node(50000, "Save", 1));

    assert!(is_empty_layout_wrapper("pane", "", None, &[]));
    assert!(!is_empty_layout_wrapper("pane", "Main", None, &[]));
    assert!(!is_empty_layout_wrapper("button", "", None, &[]));

    let err = collect_window_ui(0, 500).expect_err("null hwnd must fail");
    assert!(matches!(err, CollectorError::TargetNotFound(_)));
}

#[cfg(windows)]
#[test]
fn native_discovery_process_inspection_and_safe_uia_smoke() {
    // 1. Inspect our own process metadata.
    let me = inspect_process(std::process::id()).expect("inspect self");
    assert_eq!(me.pid, std::process::id());
    assert!(!me.name.is_empty());
    assert!(me.exe_path.is_some());
    assert!(me.memory_bytes.unwrap_or(0) > 0);

    // 2. Discover visible native targets and verify ADR-006 filtering and detail format.
    let targets = discover_native_targets().expect("discover native targets");
    for t in &targets {
        assert!(
            !is_denied_descriptor(t),
            "ADR-006 target leaked into discovery: {t:?}"
        );
        assert!(
            !t.detail.contains("(pid "),
            "TargetDescriptor.detail must not duplicate PID: {t:?}"
        );
    }

    // 3. Safe read-only background UIA smoke test on the first visible window
    // (if any exists in this desktop session) — never touches focus.
    if let Ok(windows) = appsnap_native::list_top_level_windows()
        && let Some(first) = windows.first()
    {
        // Even if an individual protected/elevated window refuses UIA, the call
        // must never panic or hang past timeout.
        let _ = collect_window_ui(first.hwnd, 1_500);
    }
}

#[cfg(windows)]
#[test]
fn native_collector_end_to_end_pipeline_with_redaction() {
    let dir = tempdir().expect("tempdir");
    let log_path = dir.path().join("app.log");
    fs::write(
        &log_path,
        concat!(
            "14:02:11.204 ERROR Auth failed for Authorization: Bear",
            "er supersecretvalue123456\n",
            "14:02:11.500 INFO token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature_part_xyz\n",
        ),
    )
    .expect("write log");

    let storage_dir = dir.path().join("store");
    fs::create_dir_all(&storage_dir).expect("mkdir store");
    fs::write(storage_dir.join("app.db"), build_fixture_sqlite_db()).expect("write db");
    fs::write(storage_dir.join("config.toml"), "mode = 'dev'\n").expect("write toml");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let local_addr = listener.local_addr().expect("addr").to_string();

    let child_buf = ChildLogBuffer::new(32);
    child_buf.push_line("stdout", "INFO server started on loopback");

    let collector = NativeCollector::for_pid(std::process::id())
        .with_child_logs(child_buf)
        .skip_uia(true);

    let opts = CaptureOptions {
        sections: SectionMask::all(),
        redact: true,
        log_paths: vec![log_path],
        storage_dirs: vec![storage_dir],
        ..Default::default()
    };

    let mut snap = Snapshot::new(
        TargetMeta {
            label: "Appsnap Native Test".to_string(),
            ..Default::default()
        },
        "2026-11-28T15:00:00Z",
    );

    run_collectors(&[&collector], &opts, &mut snap).expect("run native collector");

    assert_eq!(snap.target.pid, Some(std::process::id()));
    assert!(snap.target.memory_bytes.unwrap_or(0) > 0);
    assert!(snap.redacted);

    // Logs contain both child stdout and tailed file, with secrets redacted.
    assert!(snap.logs.entries.len() >= 3);
    let rendered = render_text(&snap, &RenderOptions::default());
    assert!(rendered.contains("server started on loopback"));
    assert!(
        rendered.contains("<REDACTED:header>"),
        "rendered:\n{rendered}"
    );
    assert!(rendered.contains("<REDACTED:jwt>"), "rendered:\n{rendered}");
    assert!(!rendered.contains("supersecretvalue123456"));
    assert!(!rendered.contains("signature_part_xyz"));

    // Network contains our bound loopback socket.
    assert!(
        snap.network
            .sockets
            .iter()
            .any(|s| s.local == local_addr && s.state == "LISTEN"),
        "expected {local_addr} in {:?}",
        snap.network.sockets
    );

    // Storage contains SQLite summary and config.toml.
    assert!(
        snap.storage
            .items
            .iter()
            .any(|i| i.kind == StorageKind::SqliteTable && i.value.contains("orders(5)"))
    );
    assert!(
        snap.storage
            .items
            .iter()
            .any(|i| i.kind == StorageKind::File && i.key == "config.toml")
    );

    drop(listener);
}

#[test]
fn real_python_sqlite3_compatibility_if_available() {
    // Runs against real CPython `sqlite3` in live uncheckpointed WAL mode
    // whenever `python` is present on the machine.
    let dir = tempdir().expect("tempdir");
    let live_db = dir.path().join("live.sqlite");
    let snap_db = dir.path().join("snapshot.sqlite");
    let script = r#"
import shutil, sqlite3, sys, os
live_db, snap_db = sys.argv[1], sys.argv[2]
con = sqlite3.connect(live_db)
con.execute("PRAGMA journal_mode=WAL")
con.execute("PRAGMA wal_autocheckpoint=0")
con.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT)")
con.execute("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID")
con.executemany("INSERT INTO items (name) VALUES (?)", [("a",), ("b",), ("c",), ("d",)])
con.executemany("INSERT INTO kv (k, v) VALUES (?, ?)", [("x", "1"), ("y", "2")])
con.commit()
# Copy DB + uncheckpointed -wal while connection is still open so WAL frames are preserved.
shutil.copyfile(live_db, snap_db)
if os.path.exists(live_db + "-wal"):
    shutil.copyfile(live_db + "-wal", snap_db + "-wal")
con.close()
"#;
    let status = std::process::Command::new("python")
        .arg("-c")
        .arg(script)
        .arg(&live_db)
        .arg(&snap_db)
        .status();

    let Ok(st) = status else {
        return; // python not installed
    };
    if !st.success() || !snap_db.exists() {
        return;
    }

    let wal_before = fs::read(dir.path().join("snapshot.sqlite-wal")).ok();
    let summary = inspect_sqlite_readonly(&snap_db).expect("inspect real sqlite3 db");
    let items = summary
        .tables
        .iter()
        .find(|t| t.name == "items")
        .expect("items table");
    let kv = summary
        .tables
        .iter()
        .find(|t| t.name == "kv")
        .expect("kv WITHOUT ROWID table");
    assert_eq!(items.row_count, 4);
    assert_eq!(kv.row_count, 2);
    assert!(
        !dir.path().join("snapshot.sqlite-shm").exists(),
        "read-only inspector must never create -shm"
    );
    if let Some(before) = wal_before {
        assert_eq!(
            fs::read(dir.path().join("snapshot.sqlite-wal")).expect("wal unchanged"),
            before
        );
    }
}

// ---------------------------------------------------------------------------
// 7. Wave 5 Remediation Regression Tests (P0 #3, P1 #6/#7, P2 #10/#11/#12, QA #2/#4)
// ---------------------------------------------------------------------------

#[test]
fn non_file_and_symlink_paths_are_rejected_by_log_and_sqlite_inspectors() {
    let dir = tempdir().expect("tempdir");

    // Passing a directory instead of a regular file must be rejected cleanly.
    let err = tail_log_file(dir.path(), 10, 1024).expect_err("dir must be rejected");
    assert!(matches!(err, CollectorError::Unsupported(_)));
    assert!(!is_sqlite_file(dir.path()));
    let err = inspect_sqlite_readonly(dir.path()).expect_err("dir must be rejected");
    assert!(matches!(err, CollectorError::Unsupported(_)));

    let real_log = dir.path().join("real.log");
    fs::write(&real_log, "INFO hello\n").expect("write log");
    let real_db = dir.path().join("real.db");
    fs::write(&real_db, build_fixture_sqlite_db()).expect("write db");
    let real_wal = dir.path().join("other.wal");
    fs::write(
        &real_wal,
        build_fixture_wal(&[(2, build_leaf_table_page(9), 6)]),
    )
    .expect("write wal");

    let log_link = dir.path().join("link.log");
    let db_link = dir.path().join("link.db");
    let wal_link = dir.path().join("real.db-wal");

    #[cfg(windows)]
    let mk_symlink =
        |src: &std::path::Path, dst: &std::path::Path| std::os::windows::fs::symlink_file(src, dst);
    #[cfg(unix)]
    let mk_symlink =
        |src: &std::path::Path, dst: &std::path::Path| std::os::unix::fs::symlink(src, dst);

    // On Windows, creating file symlinks may require Developer Mode or elevation.
    if mk_symlink(&real_log, &log_link).is_ok() {
        let err = tail_log_file(&log_link, 10, 1024).expect_err("symlink log must be refused");
        assert!(matches!(err, CollectorError::Unsupported(_)));
    }
    if mk_symlink(&real_db, &db_link).is_ok() {
        assert!(
            !is_sqlite_file(&db_link),
            "symlink sqlite must return false"
        );
        let err = inspect_sqlite_readonly(&db_link).expect_err("symlink db must be refused");
        assert!(matches!(err, CollectorError::Unsupported(_)));
    }
    if mk_symlink(&real_wal, &wal_link).is_ok() {
        let summary = inspect_sqlite_readonly(&real_db).expect("db itself is readable");
        assert!(
            !summary.wal_applied,
            "symlinked -wal sidecar must be ignored"
        );
        let users = summary
            .tables
            .iter()
            .find(|t| t.name == "users")
            .expect("users");
        assert_eq!(users.row_count, 3);
    }
}

#[test]
fn sqlite_oversized_wal_is_bounded_and_ignored() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("bounded.db");
    fs::write(&db_path, build_fixture_sqlite_db()).expect("write db");

    let wal_path = dir.path().join("bounded.db-wal");
    let wal_file = fs::File::create(&wal_path).expect("create wal");
    wal_file
        .set_len((MAX_WAL_OVERLAY_BYTES + 4096) as u64)
        .expect("set oversized len");
    drop(wal_file);

    let summary = inspect_sqlite_readonly(&db_path).expect("inspect db with oversized wal");
    assert!(
        !summary.wal_applied,
        "oversized WAL exceeding MAX_WAL_OVERLAY_BYTES must be safely ignored"
    );
    let users = summary
        .tables
        .iter()
        .find(|t| t.name == "users")
        .expect("users");
    assert_eq!(users.row_count, 3);
}

#[test]
fn enum_windows_hardening_clamps_title_length_and_classifies_headless_errors() {
    assert_eq!(clamp_window_text_len(-1, MAX_WINDOW_TITLE_CHARS), 0);
    assert_eq!(clamp_window_text_len(i32::MIN, MAX_WINDOW_TITLE_CHARS), 0);
    assert_eq!(clamp_window_text_len(0, MAX_WINDOW_TITLE_CHARS), 0);
    assert_eq!(clamp_window_text_len(42, MAX_WINDOW_TITLE_CHARS), 42);
    assert_eq!(
        clamp_window_text_len(i32::MAX, MAX_WINDOW_TITLE_CHARS),
        MAX_WINDOW_TITLE_CHARS
    );

    assert!(is_headless_enum_windows_error(0)); // NO_ERROR
    assert!(is_headless_enum_windows_error(5)); // ERROR_ACCESS_DENIED
    assert!(is_headless_enum_windows_error(87)); // ERROR_INVALID_PARAMETER
    assert!(is_headless_enum_windows_error(1400)); // ERROR_INVALID_WINDOW_HANDLE
    assert!(!is_headless_enum_windows_error(18)); // stale ERROR_NO_MORE_FILES
    assert!(!is_headless_enum_windows_error(9999));
}

#[test]
fn merge_socket_query_results_degrades_ipv6_failures_gracefully() {
    let v4_sock = SocketEntry {
        proto: "tcp".into(),
        state: "LISTEN".into(),
        local: "127.0.0.1:8080".into(),
        remote: None,
        pid: 123,
    };
    let v6_sock = SocketEntry {
        proto: "tcp6".into(),
        state: "LISTEN".into(),
        local: "[::1]:8080".into(),
        remote: None,
        pid: 123,
    };

    // IPv4 succeeds while IPv6 fails (host with IPv6 disabled): must still return IPv4 sockets.
    let res = merge_socket_query_results(
        Ok(vec![v4_sock.clone()]),
        Ok(vec![]),
        Err(CollectorError::Other("ipv6 tcp unavailable".into())),
        Err(CollectorError::Other("ipv6 udp unavailable".into())),
    )
    .expect("IPv4 success must degrade IPv6 failure");
    assert_eq!(res, vec![v4_sock]);

    // IPv4 fails while IPv6 succeeds: must return IPv6 sockets.
    let res_v6 = merge_socket_query_results(
        Err(CollectorError::Other("ipv4 tcp unavailable".into())),
        Err(CollectorError::Other("ipv4 udp unavailable".into())),
        Ok(vec![v6_sock.clone()]),
        Ok(vec![]),
    )
    .expect("IPv6 success must succeed");
    assert_eq!(res_v6, vec![v6_sock]);

    // All four fail: must return Err.
    let err = merge_socket_query_results(
        Err(CollectorError::Other("e1".into())),
        Err(CollectorError::Other("e2".into())),
        Err(CollectorError::Other("e3".into())),
        Err(CollectorError::Other("e4".into())),
    )
    .expect_err("all failures must error");
    assert!(err.to_string().contains("e1"));
}

#[test]
fn uia_worker_slot_enforces_concurrency_cap_and_releases_on_drop() {
    let counter = AtomicUsize::new(0);
    let s1 = try_acquire_worker_slot(&counter, 2).expect("slot 1");
    let s2 = try_acquire_worker_slot(&counter, 2).expect("slot 2");
    assert_eq!(counter.load(Ordering::Acquire), 2);
    assert!(
        try_acquire_worker_slot(&counter, 2).is_none(),
        "must reject when worker limit reached"
    );

    drop(s1);
    assert_eq!(counter.load(Ordering::Acquire), 1);
    let s3 = try_acquire_worker_slot(&counter, 2).expect("slot 3 after release");
    assert_eq!(counter.load(Ordering::Acquire), 2);

    drop(s2);
    drop(s3);
    assert_eq!(counter.load(Ordering::Acquire), 0);
}

#[test]
fn child_log_buffer_stamps_utc_timestamps() {
    let buf = ChildLogBuffer::new(8);
    buf.push_line("stdout", "hello from child");
    let (entries, _, _) = buf.snapshot_entries();
    assert_eq!(entries.len(), 1);
    let ts = entries[0]
        .timestamp
        .as_deref()
        .expect("ChildLogBuffer must stamp UTC timestamp");
    assert!(
        ts.ends_with('Z') && ts.len() == 13,
        "expected HH:MM:SS.mmmZ UTC timestamp, got `{ts}`"
    );
}

#[test]
fn target_descriptor_detail_omits_redundant_pid() {
    let resolved = ResolvedNativeTarget {
        pid: 4242,
        hwnd: Some(0x1234),
        title: Some("Demo App".to_string()),
        window_rect: Some((0, 0, 800, 600)),
        process: ProcessInfo {
            pid: 4242,
            parent_pid: None,
            name: "demo.exe".to_string(),
            exe_path: Some(r"C:\Apps\demo.exe".to_string()),
            command_line: None,
            memory_bytes: Some(1024),
            cdp_port: Some(9222),
            child_pids: Vec::new(),
        },
        cdp_endpoint: Some("http://127.0.0.1:9222".to_string()),
    };

    let desc = resolved.to_descriptor();
    assert_eq!(desc.pid, Some(4242));
    assert_eq!(desc.detail, "demo.exe [cdp: http://127.0.0.1:9222]");
    assert!(!desc.detail.contains("(pid "));
}

// ---------------------------------------------------------------------------
// Pure-Rust SQLite 3 & WAL Fixture Helpers (Zero External Dependencies)
// ---------------------------------------------------------------------------

const PAGE_SIZE: usize = 4096;

fn build_fixture_sqlite_db() -> Vec<u8> {
    let mut pages = vec![0u8; PAGE_SIZE * 6];

    // Write 100-byte SQLite 3 file header on Page 1.
    pages[0..16].copy_from_slice(b"SQLite format 3\0");
    pages[16..18].copy_from_slice(&(PAGE_SIZE as u16).to_be_bytes());
    pages[18] = 1; // file format write version
    pages[19] = 1; // file format read version
    pages[20] = 0; // reserved space
    pages[21] = 64;
    pages[22] = 32;
    pages[23] = 32;
    pages[28..32].copy_from_slice(&6u32.to_be_bytes()); // db size in pages
    pages[40..44].copy_from_slice(&1u32.to_be_bytes()); // schema cookie
    pages[44..48].copy_from_slice(&4u32.to_be_bytes()); // schema format
    pages[56..60].copy_from_slice(&1u32.to_be_bytes()); // UTF-8 encoding

    // Page 1: sqlite_schema leaf B-tree starting at byte 100.
    let schema_cells = vec![
        build_schema_cell(
            1,
            "table",
            "users",
            "users",
            2,
            "CREATE TABLE users(id INT)",
        ),
        build_schema_cell(
            2,
            "table",
            "orders",
            "orders",
            3,
            "CREATE TABLE orders(id INT)",
        ),
        build_schema_cell(
            3,
            "table",
            "empty_tbl",
            "empty_tbl",
            6,
            "CREATE TABLE empty_tbl(id INT)",
        ),
        build_schema_cell(
            4,
            "table",
            "sqlite_sequence",
            "sqlite_sequence",
            6,
            "CREATE TABLE sqlite_sequence(name,seq)",
        ),
    ];
    write_leaf_page(&mut pages[0..PAGE_SIZE], 100, &schema_cells);

    // Page 2: `users` leaf table with 3 rows.
    pages[PAGE_SIZE..PAGE_SIZE * 2].copy_from_slice(&build_leaf_table_page(3));

    // Page 3: `orders` interior table pointing to Page 4 (left child) and Page 5 (right-most).
    let p3 = &mut pages[PAGE_SIZE * 2..PAGE_SIZE * 3];
    p3[0] = 0x05; // Table interior page
    p3[3..5].copy_from_slice(&1u16.to_be_bytes()); // 1 cell
    let cell_off: u16 = (PAGE_SIZE - 8) as u16;
    p3[5..7].copy_from_slice(&cell_off.to_be_bytes());
    p3[8..12].copy_from_slice(&5u32.to_be_bytes()); // right-most pointer = page 5
    p3[12..14].copy_from_slice(&cell_off.to_be_bytes()); // cell ptr 0
    // Cell: left child page 4 (u32 BE) + varint key (2).
    let off = cell_off as usize;
    p3[off..off + 4].copy_from_slice(&4u32.to_be_bytes());
    p3[off + 4] = 2;

    // Page 4: 2 rows, Page 5: 3 rows -> total 5 rows for `orders`.
    pages[PAGE_SIZE * 3..PAGE_SIZE * 4].copy_from_slice(&build_leaf_table_page(2));
    pages[PAGE_SIZE * 4..PAGE_SIZE * 5].copy_from_slice(&build_leaf_table_page(3));

    // Page 6: `empty_tbl` leaf table with 0 rows.
    pages[PAGE_SIZE * 5..PAGE_SIZE * 6].copy_from_slice(&build_leaf_table_page(0));

    pages
}

fn build_leaf_table_page(row_count: usize) -> Vec<u8> {
    let mut page = vec![0u8; PAGE_SIZE];
    let mut cells = Vec::with_capacity(row_count);
    for i in 1..=row_count {
        // Minimal valid table leaf cell: payload_len=2, rowid=i, payload=[header_len=2, st=8 (int 0)]
        let mut cell = Vec::new();
        push_varint(&mut cell, 2);
        push_varint(&mut cell, i as u64);
        cell.extend_from_slice(&[2, 8]);
        cells.push(cell);
    }
    write_leaf_page(&mut page, 0, &cells);
    page
}

fn build_schema_cell(
    rowid: u64,
    obj_type: &str,
    name: &str,
    tbl_name: &str,
    rootpage: u32,
    sql: &str,
) -> Vec<u8> {
    let mut hdr_body = Vec::new();
    push_varint(&mut hdr_body, (obj_type.len() as u64) * 2 + 13);
    push_varint(&mut hdr_body, (name.len() as u64) * 2 + 13);
    push_varint(&mut hdr_body, (tbl_name.len() as u64) * 2 + 13);
    push_varint(&mut hdr_body, 4); // 4-byte BE int
    push_varint(&mut hdr_body, (sql.len() as u64) * 2 + 13);

    let mut hdr_len_varint = Vec::new();
    push_varint(&mut hdr_len_varint, (hdr_body.len() + 1) as u64);
    let total_hdr_len = hdr_body.len() + hdr_len_varint.len();
    hdr_len_varint.clear();
    push_varint(&mut hdr_len_varint, total_hdr_len as u64);

    let mut payload = Vec::new();
    payload.extend_from_slice(&hdr_len_varint);
    payload.extend_from_slice(&hdr_body);
    payload.extend_from_slice(obj_type.as_bytes());
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(tbl_name.as_bytes());
    payload.extend_from_slice(&rootpage.to_be_bytes());
    payload.extend_from_slice(sql.as_bytes());

    let mut cell = Vec::new();
    push_varint(&mut cell, payload.len() as u64);
    push_varint(&mut cell, rowid);
    cell.extend_from_slice(&payload);
    cell
}

fn write_leaf_page(page: &mut [u8], header_off: usize, cells: &[Vec<u8>]) {
    page[header_off] = 0x0D; // Table leaf page
    page[header_off + 3..header_off + 5].copy_from_slice(&(cells.len() as u16).to_be_bytes());

    let mut content_pos = page.len();
    for (idx, cell) in cells.iter().enumerate() {
        content_pos -= cell.len();
        page[content_pos..content_pos + cell.len()].copy_from_slice(cell);
        let ptr_off = header_off + 8 + idx * 2;
        page[ptr_off..ptr_off + 2].copy_from_slice(&(content_pos as u16).to_be_bytes());
    }
    let start_u16 = if content_pos == 65536 {
        0
    } else {
        content_pos as u16
    };
    page[header_off + 5..header_off + 7].copy_from_slice(&start_u16.to_be_bytes());
}

fn push_varint(out: &mut Vec<u8>, mut val: u64) {
    let mut tmp = [0u8; 9];
    let mut n = 0usize;
    tmp[0] = (val & 0x7F) as u8;
    val >>= 7;
    n += 1;
    while val > 0 && n < 9 {
        tmp[n] = ((val & 0x7F) as u8) | 0x80;
        val >>= 7;
        n += 1;
    }
    for i in (0..n).rev() {
        out.push(tmp[i]);
    }
}

fn build_fixture_wal(frames: &[(u32, Vec<u8>, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let salt1: u32 = 0x1122_3344;
    let salt2: u32 = 0x5566_7788;

    // 32-byte WAL header (little-endian checksum magic 0x377f0682).
    let mut hdr = [0u8; 32];
    hdr[0..4].copy_from_slice(&0x377f_0682u32.to_be_bytes());
    hdr[4..8].copy_from_slice(&3_007_000u32.to_be_bytes());
    hdr[8..12].copy_from_slice(&(PAGE_SIZE as u32).to_be_bytes());
    hdr[12..16].copy_from_slice(&1u32.to_be_bytes());
    hdr[16..20].copy_from_slice(&salt1.to_be_bytes());
    hdr[20..24].copy_from_slice(&salt2.to_be_bytes());
    let mut cksum = test_wal_cksum(&hdr[..24], (0, 0));
    hdr[24..28].copy_from_slice(&cksum.0.to_be_bytes());
    hdr[28..32].copy_from_slice(&cksum.1.to_be_bytes());
    out.extend_from_slice(&hdr);

    for (page_no, page_bytes, db_size_commit) in frames {
        assert_eq!(page_bytes.len(), PAGE_SIZE);
        let mut fhdr = [0u8; 24];
        fhdr[0..4].copy_from_slice(&page_no.to_be_bytes());
        fhdr[4..8].copy_from_slice(&db_size_commit.to_be_bytes());
        fhdr[8..12].copy_from_slice(&salt1.to_be_bytes());
        fhdr[12..16].copy_from_slice(&salt2.to_be_bytes());
        cksum = test_wal_cksum(&fhdr[..8], cksum);
        cksum = test_wal_cksum(page_bytes, cksum);
        fhdr[16..20].copy_from_slice(&cksum.0.to_be_bytes());
        fhdr[20..24].copy_from_slice(&cksum.1.to_be_bytes());
        out.extend_from_slice(&fhdr);
        out.extend_from_slice(page_bytes);
    }

    out
}

fn test_wal_cksum(data: &[u8], initial: (u32, u32)) -> (u32, u32) {
    let (mut s0, mut s1) = initial;
    for chunk in data.chunks_exact(8) {
        let w0 = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let w1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        s0 = s0.wrapping_add(w0).wrapping_add(s1);
        s1 = s1.wrapping_add(w1).wrapping_add(s0);
    }
    (s0, s1)
}

// ---------------------------------------------------------------------------
// Metrics Collector & Leak Detection Tests
// ---------------------------------------------------------------------------

struct MockMetricsSampler {
    samples: Vec<appsnap_core::ProcessMetricsSample>,
    idx: usize,
}

impl appsnap_native::ProcessTreeSampler for MockMetricsSampler {
    fn sample(
        &mut self,
        elapsed_ms: u64,
    ) -> Result<appsnap_core::ProcessMetricsSample, CollectorError> {
        let mut s = if self.idx < self.samples.len() {
            let item = self.samples[self.idx].clone();
            self.idx += 1;
            item
        } else {
            return Err(CollectorError::TargetNotFound("mock exited".to_string()));
        };
        if s.timestamp_ms == 0 && self.idx > 1 {
            s.timestamp_ms = elapsed_ms;
        }
        Ok(s)
    }
}

#[test]
fn metrics_follow_and_watch_with_mock_sampler_reports_memory_rising_not_raw_samples() {
    use appsnap_core::{MetricsFollowConfig, ProcessMetricsSample};
    use appsnap_native::{
        FollowMetricsOptions, collect_metrics_window, follow_metrics_with_sampler,
    };
    use std::time::Duration;

    let mb = 1024 * 1024;
    let samples: Vec<ProcessMetricsSample> = (0..10u64)
        .map(|i| ProcessMetricsSample {
            timestamp_ms: i * 500,
            process_count: 2,
            cpu_pct_tenths: Some(150),
            memory_bytes: (10 + i) * mb,
            handles: Some(120),
            threads: Some(8),
            open_sockets: 3,
        })
        .collect();

    let mut watch_sampler = MockMetricsSampler {
        samples: samples.clone(),
        idx: 0,
    };
    let section =
        collect_metrics_window(&mut watch_sampler, 120, 25, &MetricsFollowConfig::default())
            .expect("watch metrics");
    assert!(section.sample_count >= 2);
    assert!(section.min.is_some());
    assert!(section.max.is_some());

    let mut follow_sampler = MockMetricsSampler { samples, idx: 0 };
    let mut out = Vec::new();
    let opts = FollowMetricsOptions {
        label: "leaky-app".to_string(),
        pid: 9999,
        interval: Duration::from_millis(10),
        duration: Some(Duration::from_millis(500)),
        json: false,
        config: MetricsFollowConfig::default(),
    };
    follow_metrics_with_sampler(&mut follow_sampler, &opts, &mut out).expect("follow metrics");
    let text = String::from_utf8(out).expect("utf8");
    let lines: Vec<&str> = text.lines().collect();
    assert!(
        lines.iter().any(|l| l.contains("memory rising")),
        "expected 'memory rising' alert in:\n{text}"
    );
    assert!(
        lines.len() <= 3,
        "expected concise lines (baseline + memory rising + exit), not raw sample stream:\n{text}"
    );
    assert_eq!(appsnap_native::compute_watch_step_ms(4_000, 1_200), 1_200);
    assert_eq!(appsnap_native::compute_watch_step_ms(1_200, 800), 600);
    assert_eq!(appsnap_native::compute_watch_step_ms(40, 10), 25);
}

#[cfg(windows)]
#[test]
fn windows_live_process_tree_metrics_collects_cpu_memory_handles_threads_and_sockets() {
    use appsnap_native::collect_metrics_for_pid;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind socket");
    let _local = listener.local_addr().expect("addr");
    let section = collect_metrics_for_pid(std::process::id(), &[], 120, 40)
        .expect("collect live process metrics");
    let cur = section.current.expect("current sample");
    assert!(cur.process_count >= 1);
    assert!(cur.memory_bytes > 0);
    assert!(cur.handles.is_some_and(|h| h > 0));
    assert!(cur.threads.is_some_and(|t| t >= 1));
    assert!(cur.cpu_pct_tenths.is_some());
    assert!(cur.open_sockets >= 1);
    assert!(section.sample_count >= 2);
    assert!(section.min.is_some());
    assert!(section.max.is_some());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_live_process_tree_metrics_collects_proc_stats() {
    use appsnap_native::collect_metrics_for_pid;

    let section = collect_metrics_for_pid(std::process::id(), &[], 120, 40)
        .expect("collect live linux /proc process metrics");
    let cur = section.current.expect("current sample");
    assert!(cur.process_count >= 1);
    assert!(cur.memory_bytes > 0);
    assert!(cur.handles.is_some_and(|h| h > 0));
    assert!(cur.threads.is_some_and(|t| t >= 1));
    assert!(cur.cpu_pct_tenths.is_some());
    assert!(section.sample_count >= 2);
    assert!(section.min.is_some());
    assert!(section.max.is_some());
}

#[test]
fn incremental_log_file_handles_append_unchanged_truncation_and_rotation() {
    let dir = tempdir().expect("tempdir");
    let log_path = dir.path().join("app.log");
    fs::write(
        &log_path,
        "12:00:01 INFO boot one\n12:00:02 WARN boot two\n",
    )
    .expect("write initial");

    // 1. Initial read returns initial lines and produces cursor.
    let first = read_log_file_incremental(&log_path, None, 100, DEFAULT_LOG_TAIL_BYTES)
        .expect("initial read");
    assert_eq!(first.entries.len(), 2);
    assert!(!first.reset);

    // 2. Second read with no change returns empty (`unchanged`).
    let second = read_log_file_incremental(
        &log_path,
        Some(&first.next_cursor),
        100,
        DEFAULT_LOG_TAIL_BYTES,
    )
    .expect("unchanged read");
    assert!(second.entries.is_empty());
    assert!(!second.reset);

    // 3. Append new line -> returns only the new line.
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .expect("open append");
        writeln!(f, "12:00:03 ERROR appended error").expect("append");
    }
    let third = read_log_file_incremental(
        &log_path,
        Some(&second.next_cursor),
        100,
        DEFAULT_LOG_TAIL_BYTES,
    )
    .expect("append read");
    assert_eq!(third.entries.len(), 1);
    assert_eq!(third.entries[0].level, LogLevel::Error);
    assert!(third.entries[0].message.contains("appended error"));
    assert!(!third.reset);

    // 4. Truncate to shorter content -> cursor resets cleanly.
    fs::write(&log_path, "12:01:00 INFO truncated fresh\n").expect("truncate");
    let fourth = read_log_file_incremental(
        &log_path,
        Some(&third.next_cursor),
        100,
        DEFAULT_LOG_TAIL_BYTES,
    )
    .expect("truncated read");
    assert!(fourth.reset);
    assert!(
        fourth
            .reset_reason
            .as_deref()
            .is_some_and(|r| r.contains("truncated"))
    );
    assert_eq!(fourth.entries.len(), 1);
    assert!(fourth.entries[0].message.contains("truncated fresh"));

    // 5. Rotate/replace with DIFFERENT content LONGER than previous offset -> hash mismatch resets cursor.
    fs::write(
        &log_path,
        "12:02:00 INFO rotated line A with extra padding to exceed prior length\n\
         12:02:01 WARN rotated line B\n",
    )
    .expect("rotate");
    let fifth = read_log_file_incremental(
        &log_path,
        Some(&fourth.next_cursor),
        100,
        DEFAULT_LOG_TAIL_BYTES,
    )
    .expect("rotated read");
    assert!(fifth.reset);
    assert!(
        fifth
            .reset_reason
            .as_deref()
            .is_some_and(|r| r.contains("rotated"))
    );
    assert_eq!(fifth.entries.len(), 2);
    assert!(fifth.entries[0].message.contains("rotated line A"));

    // 6. Multi-file incremental helper enforces ADR-006.
    let mut cursors = std::collections::BTreeMap::new();
    let denied = PathBuf::from(r"C:\Users\User\Tools\sing-box\proxy.log");
    let err = collect_log_files_incremental(&[denied], &mut cursors, 50)
        .expect_err("ADR-006 path must be refused");
    assert!(matches!(err, CollectorError::DeniedTarget { .. }));
}

#[test]
fn child_log_buffer_read_since_tracks_cursor_and_eviction() {
    let buf = ChildLogBuffer::new(3);
    buf.push_line("stdout", "line 1");
    buf.push_line("stderr", "ERROR line 2");

    let r1 = buf.read_since(0);
    assert_eq!(r1.entries.len(), 2);
    assert_eq!(r1.next_cursor, 2);
    assert_eq!(r1.dropped, 0);

    let r2 = buf.read_since(r1.next_cursor);
    assert!(r2.entries.is_empty());
    assert_eq!(r2.next_cursor, 2);

    buf.push_line("stdout", "line 3");
    let r3 = buf.read_since(r2.next_cursor);
    assert_eq!(r3.entries.len(), 1);
    assert_eq!(r3.entries[0].message, "line 3");
    assert_eq!(r3.next_cursor, 3);

    // Overflow ring capacity (3) before reading -> dropped count is reported.
    for i in 4..=8 {
        buf.push_line("stdout", &format!("line {i}"));
    }
    let r4 = buf.read_since(r3.next_cursor);
    assert_eq!(r4.entries.len(), 3);
    assert_eq!(r4.dropped, 2);
    assert_eq!(r4.entries[0].message, "line 6");
    assert_eq!(r4.entries[2].message, "line 8");
}

/// Starts a shell whose own child keeps the output pipes open for 30 s, and
/// waits until that grandchild is running.
fn spawn_shell_with_grandchild() -> appsnap_native::ManagedChild {
    let buf = ChildLogBuffer::default();
    let (prog, args): (&str, Vec<String>) = if cfg!(windows) {
        (
            "cmd",
            vec![
                "/C".to_string(),
                "echo ready& ping -n 30 127.0.0.1 >nul".to_string(),
            ],
        )
    } else {
        (
            "sh",
            vec!["-c".to_string(), "echo ready; sleep 30; :".to_string()],
        )
    };
    let child =
        spawn_managed_child_with_sinks(prog, &args, None, None, buf.clone()).expect("spawn child");
    let start = std::time::Instant::now();
    while buf.read_since(0).entries.is_empty() {
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "shell did not start"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    child
}

#[test]
fn managed_child_drop_does_not_wait_for_grandchildren() {
    let child = spawn_shell_with_grandchild();
    let start = std::time::Instant::now();
    drop(child);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "dropping ManagedChild should kill child promptly instead of waiting 30s"
    );
}

#[test]
fn managed_child_kill_does_not_wait_for_grandchildren() {
    let mut child = spawn_shell_with_grandchild();
    let start = std::time::Instant::now();
    child.kill().expect("kill child");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "ManagedChild::kill should return promptly instead of waiting 30s"
    );
    let logs = child.buffer().read_since(0);
    assert_eq!(logs.entries[0].message.trim(), "ready");
}
