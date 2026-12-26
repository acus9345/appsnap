use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use appsnap_core::{
    CaptureOptions, Collector, CollectorError, DEFAULT_BUDGET_CHARS, DiffKind, FileCursorState,
    FixedClock, GcPolicy, LogBatch, LogCursorStore, LogEntry, LogGrouper, LogLevel, LogsSection,
    MAX_FRAME_BYTES, MAX_LOG_ENTRIES, MAX_UI_NODES, MAX_VALUE_RENDER_CHARS, NetRequest,
    RenderOptions, SCHEMA_VERSION, SectionMask, Snapshot, SnapshotStore, SocketEntry, StorageItem,
    StorageKind, StoreError, StreamCursorState, TargetDescriptor, TargetKind, TargetMeta, UiNode,
    check_path, check_process, check_target_descriptor, check_target_meta, diff_snapshots,
    diff_text_lines, filter_targets, format_log_group, format_log_line, group_log_entries,
    is_denied_path, is_denied_process_name, is_denied_text, is_sensitive_header, is_sensitive_key,
    normalize_log_message, redact_key_value, redact_snapshot, redact_text, redact_url, render_diff,
    render_json, render_logs_text, render_logs_text_with_warning, render_text, run_collectors,
    sanitize_agent_id, select_budgeted_log_indices, slugify,
};
use chrono::{DateTime, Duration, Utc};
use tempfile::TempDir;

fn sample_snapshot() -> Snapshot {
    let mut snap = Snapshot::new(
        TargetMeta {
            label: "Acme Dashboard".to_string(),
            kind: TargetKind::Hybrid,
            pid: Some(18420),
            exe: Some(r"C:\Apps\Acme\acme.exe".to_string()),
            url: Some("http://localhost:3000/orders".to_string()),
            title: Some("Orders — Acme".to_string()),
            viewport: Some((1440, 900)),
            focus_ref: Some("e5".to_string()),
            memory_bytes: Some(142 * 1024 * 1024),
            extra: BTreeMap::new(),
        },
        "2026-11-28T02:45:00Z",
    );

    snap.ui.nodes = vec![
        UiNode {
            id: "e1".into(),
            role: "nav".into(),
            name: "Main".into(),
            value: None,
            states: vec![],
            depth: 0,
            bounds: None,
        },
        UiNode {
            id: "e2".into(),
            role: "link".into(),
            name: "Dashboard".into(),
            value: None,
            states: vec![],
            depth: 1,
            bounds: None,
        },
        UiNode {
            id: "e3".into(),
            role: "link".into(),
            name: "Orders".into(),
            value: None,
            states: vec!["current".into()],
            depth: 1,
            bounds: None,
        },
        UiNode {
            id: "e5".into(),
            role: "input".into(),
            name: "Search orders".into(),
            value: Some("ORD-99".into()),
            states: vec!["focused".into()],
            depth: 0,
            bounds: Some((10, 20, 200, 32)),
        },
        UiNode {
            id: "e7".into(),
            role: "alert".into(),
            name: "Failed to load order #99 (502)".into(),
            value: None,
            states: vec![],
            depth: 0,
            bounds: None,
        },
    ];

    snap.logs.entries = vec![
        LogEntry {
            timestamp: Some("14:02:11.204".into()),
            level: LogLevel::Error,
            source: "console".into(),
            message: "TypeError: Cannot read properties of undefined".into(),
            location: None,
        },
        LogEntry {
            timestamp: Some("14:02:11.310".into()),
            level: LogLevel::Warn,
            source: "console".into(),
            message: "Retry 1/3 scheduled in 1000ms".into(),
            location: None,
        },
        LogEntry {
            timestamp: Some("14:02:12.400".into()),
            level: LogLevel::Info,
            source: "stdout".into(),
            message: "GET /api/orders/99 -> 502 (112ms)".into(),
            location: None,
        },
    ];

    snap.network.requests = vec![
        NetRequest {
            method: "GET".into(),
            url: "/api/orders/99".into(),
            status: Some(502),
            duration_ms: Some(112),
            bytes: Some(248),
            failed: true,
            error: Some("Bad Gateway".into()),
            headers: BTreeMap::new(),
            body_preview: None,
        },
        NetRequest {
            method: "GET".into(),
            url: "/api/orders?q=ORD-99".into(),
            status: Some(200),
            duration_ms: Some(34),
            bytes: Some(4300),
            failed: false,
            error: None,
            headers: BTreeMap::new(),
            body_preview: None,
        },
    ];
    snap.network.sockets = vec![
        SocketEntry {
            proto: "tcp".into(),
            state: "LISTEN".into(),
            local: "127.0.0.1:3000".into(),
            remote: None,
            pid: 18420,
        },
        SocketEntry {
            proto: "tcp".into(),
            state: "ESTABLISHED".into(),
            local: "127.0.0.1:54112".into(),
            remote: Some("127.0.0.1:5432".into()),
            pid: 18420,
        },
    ];

    snap.storage.items = vec![
        StorageItem {
            kind: StorageKind::LocalStorage,
            scope: None,
            key: "theme".into(),
            value: "dark".into(),
            flags: vec![],
        },
        StorageItem {
            kind: StorageKind::LocalStorage,
            scope: None,
            key: "auth_token".into(),
            value: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U".into(),
            flags: vec![],
        },
        StorageItem {
            kind: StorageKind::Cookie,
            scope: None,
            key: "session_id".into(),
            value: "s9876543210".into(),
            flags: vec!["HttpOnly".into(), "SameSite=Lax".into(), "domain=localhost".into()],
        },
        StorageItem {
            kind: StorageKind::IndexedDb,
            scope: None,
            key: "acme-cache".into(),
            value: "orders(128), products(42)".into(),
            flags: vec![],
        },
    ];

    snap
}

#[test]
fn denylist_blocks_all_adr006_processes_and_paths() {
    for name in [
        "sing-box.exe",
        "SING-BOX.EXE",
        "sing-box",
        "singbox-watch.exe",
        "singbox-watch",
        "proxy-tray.exe",
        "Proxy-Tray.EXE",
        r"C:\Users\User\Tools\sing-box\sing-box.exe",
    ] {
        assert!(is_denied_process_name(name), "expected denied: {name}");
        assert!(check_process(Some(name), None).is_err());
    }

    for path in [
        r"C:\Users\User\Tools\sing-box\config.json",
        r"C:\Users\User\Tools\sing-box",
        r"\\?\C:\Users\User\Tools\singbox-watch\watch.log",
        "C:/Users/User/Tools/singbox-watch/state.db",
        r"Tools\sing-box\tun.json",
        r"D:\somewhere\proxy-tray.exe",
    ] {
        assert!(is_denied_path(path), "expected denied path: {path}");
        assert!(check_path(&PathBuf::from(path)).is_err());
    }

    // Legitimate apps and similar-looking names must NOT be blocked.
    for ok in [
        "notepad.exe",
        "chrome.exe",
        r"C:\Users\User\Tools\my-app\app.exe",
        r"C:\Users\User\Tools\sing-boxer\readme.txt",
        "box.exe",
    ] {
        assert!(!is_denied_process_name(ok), "false positive name: {ok}");
        assert!(!is_denied_path(ok), "false positive path: {ok}");
    }
}

#[test]
fn denylist_filters_targets_and_blocks_target_meta() {
    let targets = vec![
        TargetDescriptor {
            id: "1".into(),
            kind: TargetKind::Native,
            title: "Notepad".into(),
            detail: r"C:\Windows\System32\notepad.exe".into(),
            pid: Some(100),
            cdp_endpoint: None,
        },
        TargetDescriptor {
            id: "2".into(),
            kind: TargetKind::Native,
            title: "Proxy Tray".into(),
            detail: r"C:\Users\User\Tools\sing-box\proxy-tray.exe".into(),
            pid: Some(200),
            cdp_endpoint: None,
        },
        TargetDescriptor {
            id: "3".into(),
            kind: TargetKind::Native,
            title: "singbox-watch".into(),
            detail: "watcher".into(),
            pid: Some(300),
            cdp_endpoint: None,
        },
    ];

    assert!(check_target_descriptor(&targets[1]).is_err());
    let filtered = filter_targets(targets);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].title, "Notepad");

    let mut bad_meta = TargetMeta {
        label: "Proxy".into(),
        exe: Some(r"C:\Users\User\Tools\sing-box\sing-box.exe".into()),
        ..TargetMeta::default()
    };
    assert!(matches!(
        check_target_meta(&bad_meta),
        Err(CollectorError::DeniedTarget { .. })
    ));

    bad_meta.exe = None;
    bad_meta.extra.insert(
        "cmdline".into(),
        r"C:\Users\User\Tools\singbox-watch\run.exe".into(),
    );
    assert!(matches!(
        check_target_meta(&bad_meta),
        Err(CollectorError::DeniedTarget { .. })
    ));
}

#[test]
fn redactor_masks_keys_headers_urls_and_token_patterns() {
    assert!(is_sensitive_key("auth_token"));
    assert!(is_sensitive_key("SESSION_ID"));
    assert!(is_sensitive_key("x-api-key"));
    assert!(is_sensitive_key("private_key"));
    assert!(is_sensitive_key("pwd"));
    assert!(is_sensitive_key("user_pwd"));
    assert!(!is_sensitive_key("theme"));
    assert!(!is_sensitive_key("author"));
    assert!(!is_sensitive_key("draft_search"));

    assert!(is_sensitive_header("Authorization"));
    assert!(is_sensitive_header("set-cookie"));
    assert!(is_sensitive_header("X-Api-Key"));
    assert!(!is_sensitive_header("Content-Type"));

    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
    assert_eq!(redact_key_value("auth_token", jwt), "<REDACTED:jwt>");
    assert_eq!(redact_key_value("session_id", "abc123"), "<REDACTED>");
    assert_eq!(redact_key_value("theme", "dark"), "dark");

    let text = [
        concat!("Authorization: Bear", "er supersecretvalue12345").to_string(),
        format!("jwt={jwt}"),
        "password=myplainpass99".to_string(),
        "openai=sk-proj-1234567890abcdefghijklmnop".to_string(),
        "gh=ghp_1234567890abcdefghijklmnop".to_string(),
        concat!("aws=AKIA", "IOSFODNN7EXAMPLE").to_string(),
        "google=AIzaSyD-1234567890abcdefghijklmno".to_string(),
        concat!("slack=xoxb-", "1234567890-abcdefghij").to_string(),
        "basic=Basic dXNlcjpwYXNzMTIzNA==".to_string(),
    ]
    .join("\n");
    let scrubbed = redact_text(&text);
    assert!(!scrubbed.contains("supersecretvalue12345"));
    assert!(!scrubbed.contains("myplainpass99"));
    assert!(scrubbed.contains("password=<REDACTED>"));
    assert!(!scrubbed.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
    assert!(!scrubbed.contains("sk-proj-1234567890"));
    assert!(!scrubbed.contains("ghp_1234567890"));
    assert!(!scrubbed.contains(concat!("AKIA", "IOSFODNN7EXAMPLE")));
    assert!(!scrubbed.contains("AIzaSyD-1234567890"));
    assert!(!scrubbed.contains(concat!("xoxb-", "1234567890")));
    assert!(!scrubbed.contains("dXNlcjpwYXNzMTIzNA=="));
    assert!(scrubbed.contains("<REDACTED:header>"));
    assert!(scrubbed.contains("<REDACTED:jwt>"));
    assert!(scrubbed.contains("<REDACTED:api_key>"));
    assert!(scrubbed.contains("<REDACTED:basic>"));

    let url = "https://admin:hunter2@api.example.com/v1?q=orders&api_key=secret999&token=eyJhbGciOiJIUzI1NiJ9.eyJ1IjoxfQ.abcdef123456";
    let scrubbed_url = redact_url(url);
    assert!(!scrubbed_url.contains("hunter2"));
    assert!(!scrubbed_url.contains("secret999"));
    assert!(!scrubbed_url.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(scrubbed_url.contains("q=orders"));
    assert!(scrubbed_url.contains("api_key=<REDACTED>"));
    assert!(scrubbed_url.contains("token=<REDACTED:jwt>"));
}

#[test]
fn redact_snapshot_scrubs_all_sections_including_headers_and_password_inputs() {
    let mut snap = sample_snapshot();
    snap.ui.nodes.push(UiNode {
        id: "e9".into(),
        role: "password".into(),
        name: "Account Password".into(),
        value: Some("my-super-secret".into()),
        states: vec![],
        depth: 0,
        bounds: None,
    });
    snap.network.requests[0].headers.insert(
        "Authorization".into(),
        concat!("Bear", "er tok_1234567890abcdef").into(),
    );
    snap.network.requests[0]
        .headers
        .insert("Content-Type".into(), "application/json".into());
    snap.network.requests[0].body_preview = Some(r#"{"password":"topsecret","order":99}"#.into());

    redact_snapshot(&mut snap);
    assert!(snap.redacted);
    assert_eq!(
        snap.ui.nodes.last().unwrap().value.as_deref(),
        Some("<REDACTED>")
    );
    assert_eq!(
        snap.network.requests[0]
            .headers
            .get("Authorization")
            .map(String::as_str),
        Some("<REDACTED:bearer>")
    );
    assert_eq!(
        snap.network.requests[0]
            .headers
            .get("Content-Type")
            .map(String::as_str),
        Some("application/json")
    );
    let body = snap.network.requests[0].body_preview.as_deref().unwrap();
    assert!(!body.contains("topsecret"));
    assert!(body.contains(r#""order":99"#));
    assert_eq!(snap.storage.items[1].value, "<REDACTED:jwt>");
    assert_eq!(snap.storage.items[2].value, "<REDACTED>");
    assert_eq!(snap.storage.items[0].value, "dark");
}

#[test]
fn render_text_matches_spec_format_and_no_redact_warning() {
    let mut snap = sample_snapshot();
    redact_snapshot(&mut snap);

    let text = render_text(&snap, &RenderOptions::default());
    assert!(text.contains(
        r#"# appsnap v1 | 2026-11-28T02:45:00Z | target: "Acme Dashboard" | kind: cdp+native | pid: 18420"#
    ));
    assert!(text.contains("meta: url=http://localhost:3000/orders viewport=1440x900"));
    assert!(text.contains("mem=142MB"));
    assert!(text.contains("[ui] (5 shown / 5 total)"));
    assert!(text.contains("e5 input \"Search orders\" = \"ORD-99\" [focused]"));
    assert!(text.contains("[logs] (3 shown, 1 errors, 1 warn)"));
    assert!(text.contains("FAIL 502 GET  /api/orders/99 112ms 248B err=\"Bad Gateway\""));
    assert!(text.contains("sock LISTEN      127.0.0.1:3000"));
    assert!(text.contains("ls  auth_token = <REDACTED:jwt>"));
    assert!(
        text.contains("ck  session_id = <REDACTED> (HttpOnly, SameSite=Lax, domain=localhost)")
    );
    assert!(text.contains("idb acme-cache: orders(128), products(42)"));
    assert!(!text.contains("[WARNING: redaction disabled]"));

    snap.redacted = false;
    let unredacted = render_text(&snap, &RenderOptions::default());
    assert!(unredacted.contains("[WARNING: redaction disabled]"));
}

#[test]
fn render_text_enforces_budget_and_prioritizes_alerts_errors_and_failures() {
    let mut snap = sample_snapshot();
    for i in 0..80 {
        snap.ui.nodes.push(UiNode {
            id: format!("n{i}"),
            role: "generic".into(),
            name: format!("Low priority filler container item #{i} with extra descriptive text"),
            value: None,
            states: vec![],
            depth: 2,
            bounds: None,
        });
    }
    for i in 0..60 {
        snap.logs.entries.push(LogEntry {
            timestamp: Some(format!("14:03:{:02}.000", i % 60)),
            level: LogLevel::Debug,
            source: "app".into(),
            message: format!("Verbose debug heartbeat trace #{i} payload=abcdef123456"),
            location: None,
        });
    }
    for i in 0..40 {
        snap.network.requests.push(NetRequest {
            method: "GET".into(),
            url: format!("/static/assets/chunk-{i}.js"),
            status: Some(200),
            duration_ms: Some(12),
            bytes: Some(1024),
            failed: false,
            error: None,
            headers: BTreeMap::new(),
            body_preview: None,
        });
    }

    redact_snapshot(&mut snap);
    let budget = 1_600;
    let rendered = render_text(
        &snap,
        &RenderOptions {
            sections: SectionMask::all(),
            budget_chars: Some(budget),
            ..RenderOptions::default()
        },
    );

    assert!(
        rendered.chars().count() <= budget,
        "rendered {} chars > budget {}",
        rendered.chars().count(),
        budget
    );
    // High-priority items must survive tight truncation.
    assert!(rendered.contains("e7 alert \"Failed to load order #99 (502)\""));
    assert!(rendered.contains("e5 input \"Search orders\" = \"ORD-99\" [focused]"));
    assert!(rendered.contains("ERR [console] TypeError"));
    assert!(rendered.contains("FAIL 502 GET  /api/orders/99"));
    assert!(rendered.contains("sock LISTEN      127.0.0.1:3000"));
    assert!(rendered.contains("omitted; use --full or --section"));

    // `--full` lifts budget and renders everything.
    let full = render_text(
        &snap,
        &RenderOptions {
            sections: SectionMask::all(),
            budget_chars: None,
            ..RenderOptions::default()
        },
    );
    assert!(full.chars().count() > budget);
    assert!(!full.contains("omitted; use --full"));
}

#[test]
fn diff_engine_emits_unchanged_and_structured_deltas() {
    let mut old = sample_snapshot();
    redact_snapshot(&mut old);

    // Identical state with different timestamp/memory must be `unchanged`.
    let mut same = old.clone();
    same.captured_at = "2026-11-28T02:46:00Z".into();
    same.target.memory_bytes = Some(150 * 1024 * 1024);
    let d_same = diff_snapshots(&old, &same, SectionMask::all());
    assert!(d_same.is_unchanged());
    assert_eq!(render_diff(&d_same, None), "unchanged");

    // Mutate each section.
    let mut changed = old.clone();
    changed.target.url = Some("http://localhost:3000/orders/99".into());
    changed.ui.nodes[3].value = Some("ORD-100".into()); // e5 changed
    changed.ui.nodes.remove(4); // e7 removed
    changed.ui.nodes.push(UiNode {
        id: "e8".into(),
        role: "status".into(),
        name: "Order loaded".into(),
        value: None,
        states: vec![],
        depth: 0,
        bounds: None,
    });
    changed.logs.entries.push(LogEntry {
        timestamp: Some("14:02:15.000".into()),
        level: LogLevel::Info,
        source: "console".into(),
        message: "Order #99 loaded".into(),
        location: None,
    });
    changed.network.sockets[1].state = "CLOSE_WAIT".into();
    changed.storage.items[0].value = "light".into();

    let diff = diff_snapshots(&old, &changed, SectionMask::all());
    assert!(!diff.is_unchanged());
    assert!(
        diff.ui
            .iter()
            .any(|l| l.kind == DiffKind::Changed && l.text.contains("ORD-100"))
    );
    assert!(
        diff.ui
            .iter()
            .any(|l| l.kind == DiffKind::Removed && l.text.contains("e7 alert"))
    );
    assert!(
        diff.ui
            .iter()
            .any(|l| l.kind == DiffKind::Added && l.text.contains("e8 status"))
    );
    assert!(
        diff.logs
            .iter()
            .any(|l| l.kind == DiffKind::Added && l.text.contains("Order #99 loaded"))
    );
    assert!(
        diff.network
            .iter()
            .any(|l| l.kind == DiffKind::Changed && l.text.contains("CLOSE_WAIT"))
    );
    assert!(
        diff.storage
            .iter()
            .any(|l| l.kind == DiffKind::Changed && l.text.contains("light"))
    );

    let rendered = render_diff(&diff, None);
    assert!(rendered.contains("[meta]"));
    assert!(rendered.contains("[ui]"));
    assert!(rendered.contains("[logs]"));
    assert!(rendered.contains("[network]"));
    assert!(rendered.contains("[storage]"));
    assert!(rendered.contains("~ "));
    assert!(rendered.contains("+ "));
    assert!(rendered.contains("- "));

    // Plain text fallback diff ignores `# appsnap ...` timestamp line.
    let txt_a = render_text(&old, &RenderOptions::default());
    let txt_b = render_text(&same, &RenderOptions::default());
    assert_eq!(diff_text_lines(&txt_a, &txt_b), "unchanged");
}

#[test]
fn store_saves_lists_loads_latest_and_runs_age_and_size_gc() {
    let tmp = TempDir::new().expect("tempdir");
    let t0 = DateTime::parse_from_rfc3339("2026-11-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    let store_t0 = SnapshotStore::with_clock(tmp.path().to_path_buf(), Arc::new(FixedClock(t0)))
        .with_auto_gc(None);

    let mut snap1 = sample_snapshot();
    snap1.target.label = "42-My App".into();
    redact_snapshot(&mut snap1);
    let txt1 = render_text(&snap1, &RenderOptions::default());
    let saved1 = store_t0.save(&snap1, &txt1).expect("save 1");
    assert!(saved1.json_path.exists());
    assert!(saved1.txt_path.exists());
    assert_eq!(saved1.slug, "42-my-app");

    // Save a second snapshot at the exact same timestamp to test collision handling.
    let saved1_dup = store_t0.save(&snap1, &txt1).expect("save 1 dup");
    assert_ne!(saved1.id, saved1_dup.id);
    assert_eq!(saved1_dup.slug, "42-my-app");

    // Save a newer snapshot 10 days later.
    let t10 = t0 + Duration::days(10);
    let store_t10 = SnapshotStore::with_clock(tmp.path().to_path_buf(), Arc::new(FixedClock(t10)))
        .with_auto_gc(None);
    let mut snap2 = snap1.clone();
    snap2.captured_at = "2026-11-11T12:00:00Z".into();
    snap2.target.title = Some("Updated Title".into());
    let txt2 = render_text(&snap2, &RenderOptions::default());
    let saved2 = store_t10.save(&snap2, &txt2).expect("save 2");

    let history = store_t10.list_history(None).expect("history");
    assert_eq!(history.len(), 3);
    assert_eq!(history[0].id, saved2.id);

    // `latest_for_target` matches by label or slug even with numeric prefix.
    let (latest_entry, latest_snap) = store_t10
        .latest_for_target("42-My App")
        .expect("latest")
        .expect("some");
    assert_eq!(latest_entry.id, saved2.id);
    assert_eq!(latest_snap.target.title.as_deref(), Some("Updated Title"));

    // Age GC (7 days) removes the 2 snapshots from t0 and keeps t10.
    let report = store_t10
        .gc(GcPolicy {
            max_age_days: 7,
            max_bytes: 200 * 1024 * 1024,
        })
        .expect("gc");
    assert_eq!(report.removed_snapshots, 2);
    assert_eq!(report.removed_files, 4);
    assert_eq!(report.remaining_snapshots, 1);
    assert!(!saved1.json_path.exists());
    assert!(saved2.json_path.exists());

    // Size GC (max_bytes = 10) evicts remaining snapshot too.
    let report2 = store_t10
        .gc(GcPolicy {
            max_age_days: 30,
            max_bytes: 10,
        })
        .expect("gc size");
    assert_eq!(report2.removed_snapshots, 1);
    assert_eq!(report2.remaining_snapshots, 0);
}

struct MockCollector {
    extra_nodes: usize,
    secret_log: bool,
    discover_denied_exe: bool,
}

impl Collector for MockCollector {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn collect(&self, opts: &CaptureOptions, out: &mut Snapshot) -> Result<(), CollectorError> {
        if self.discover_denied_exe {
            out.target.exe = Some(r"C:\Users\User\Tools\sing-box\sing-box.exe".into());
        }
        if opts.sections.ui {
            for i in 0..self.extra_nodes {
                out.ui.nodes.push(UiNode {
                    id: format!("e{i}"),
                    role: "button".into(),
                    name: format!("Btn {i}"),
                    value: None,
                    states: vec![],
                    depth: 0,
                    bounds: None,
                });
            }
        }
        if opts.sections.logs && self.secret_log {
            for i in 0..(MAX_LOG_ENTRIES + 25) {
                out.logs.entries.push(LogEntry {
                    timestamp: None,
                    level: LogLevel::Info,
                    source: "mock".into(),
                    message: format!("line {i} sk-proj-1234567890abcdefghijklmnop"),
                    location: None,
                });
            }
        }
        Ok(())
    }
}

#[test]
fn pipeline_enforces_caps_redaction_and_post_collect_denylist() {
    let collector = MockCollector {
        extra_nodes: MAX_UI_NODES + 50,
        secret_log: true,
        discover_denied_exe: false,
    };
    let mut snap = Snapshot::new(
        TargetMeta {
            label: "Demo".into(),
            kind: TargetKind::Mock,
            ..TargetMeta::default()
        },
        "2026-11-28T02:45:00Z",
    );
    let opts = CaptureOptions::default();
    run_collectors(&[&collector], &opts, &mut snap).expect("collect");

    assert_eq!(snap.schema_version, SCHEMA_VERSION);
    assert_eq!(snap.ui.nodes.len(), MAX_UI_NODES);
    assert_eq!(snap.ui.total_count, Some(MAX_UI_NODES + 50));
    assert!(snap.ui.truncated);
    assert_eq!(snap.logs.entries.len(), MAX_LOG_ENTRIES);
    assert!(snap.logs.truncated);
    assert!(snap.redacted);
    assert!(snap.logs.entries[0].message.contains("<REDACTED:api_key>"));
    assert!(!snap.logs.entries[0].message.contains("sk-proj-"));

    // Post-collect denylist check catches a PID that resolves to sing-box.exe.
    let denied_collector = MockCollector {
        extra_nodes: 3,
        secret_log: false,
        discover_denied_exe: true,
    };
    let mut bad_snap = Snapshot::new(
        TargetMeta {
            label: "pid-9999".into(),
            kind: TargetKind::Native,
            pid: Some(9999),
            ..TargetMeta::default()
        },
        "2026-11-28T02:45:00Z",
    );
    let err = run_collectors(&[&denied_collector], &opts, &mut bad_snap).unwrap_err();
    assert!(matches!(err, CollectorError::DeniedTarget { .. }));
    assert!(bad_snap.ui.nodes.is_empty());

    // JSON round-trip & helpers check.
    let json = render_json(&snap, false).expect("json");
    let roundtrip: Snapshot = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(roundtrip.target.label, "Demo");
    assert_eq!(slugify("Acme — Orders (Prod)!"), "acme-orders-prod");
    assert_eq!(
        SectionMask::from_csv("ui,network").unwrap(),
        SectionMask {
            ui: true,
            logs: false,
            network: true,
            storage: false,
            metrics: false,
        }
    );
    assert!(SectionMask::from_csv("bogus").is_err());
}

struct FailingCollector;

impl Collector for FailingCollector {
    fn name(&self) -> &'static str {
        "flaky-cdp"
    }

    fn collect(&self, _opts: &CaptureOptions, _out: &mut Snapshot) -> Result<(), CollectorError> {
        Err(CollectorError::Timeout {
            collector: self.name().into(),
            timeout_ms: 5000,
        })
    }
}

#[test]
fn partial_collector_failure_records_warning_and_tiny_budget_is_bounded() {
    let ok = MockCollector {
        extra_nodes: 2,
        secret_log: false,
        discover_denied_exe: false,
    };
    let flaky = FailingCollector;
    let mut snap = Snapshot::new(
        TargetMeta {
            label: "Hybrid".into(),
            kind: TargetKind::Hybrid,
            ..TargetMeta::default()
        },
        "2026-11-28T02:45:00Z",
    );
    let opts = CaptureOptions {
        redact: false,
        ..CaptureOptions::default()
    };

    run_collectors(&[&flaky, &ok], &opts, &mut snap).expect("partial success should succeed");
    assert_eq!(snap.ui.nodes.len(), 2);
    assert!(!snap.redacted);
    assert_eq!(snap.warnings.len(), 1);
    assert!(snap.warnings[0].contains("flaky-cdp"));

    // All collectors failing returns Err.
    let mut snap_fail = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    assert!(matches!(
        run_collectors(&[&flaky], &opts, &mut snap_fail),
        Err(CollectorError::Timeout { .. })
    ));

    // Tiny budgets never panic or exceed their limit.
    for budget in [1, 10, 50, 200] {
        let out = render_text(
            &snap,
            &RenderOptions {
                sections: SectionMask::all(),
                budget_chars: Some(budget),
                ..RenderOptions::default()
            },
        );
        assert!(out.chars().count() <= budget, "budget {budget} exceeded");
    }
}

#[test]
fn p0_redactor_fixes_authorization_quoted_kv_sentinels_label_scope_and_cookies() {
    // P0 #1: Narrow `author` exemption so `authorization*` keys redact, while exact author words stay clear.
    for sensitive in [
        "authorization",
        "authorized",
        "authorization_code",
        "x_authorization",
        "proxy_authorization",
        "PHPSESSID",
        "connect.sid",
        "csrf_token",
        "X-XSRF-TOKEN",
        "sess_id",
    ] {
        assert!(
            is_sensitive_key(sensitive),
            "expected sensitive: {sensitive}"
        );
    }
    for benign in [
        "author",
        "authors",
        "authored",
        "authoring",
        "authorship",
        "author_name",
        "sidebar",
        "inside",
        "assessment",
    ] {
        assert!(!is_sensitive_key(benign), "false positive key: {benign}");
    }

    // P0 #1: Quoted key=value assignments and <REDACTED> prefix spoofing.
    let quoted_and_spoofed = concat!(
        "password=\"hunter2\" api_key='secret value' auth_token=\"opaque token\" ",
        "note=\"Bear",
        "er supersecretvalue12345\" ",
        "spoof1=<REDACTED>sk-proj-1234567890abcdefghijklmnop ",
        "spoof2=\"<REDACTED> sk-proj-9999999999abcdefghijklmnop\" ",
        "already=<REDACTED:jwt>"
    );
    let scrubbed = redact_text(quoted_and_spoofed);
    assert!(!scrubbed.contains("hunter2"), "leaked password: {scrubbed}");
    assert!(
        !scrubbed.contains("secret value"),
        "leaked api_key: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("opaque token"),
        "leaked auth_token: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("supersecretvalue12345"),
        "leaked bearer: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("sk-proj-1234567890"),
        "spoof1 bypassed: {scrubbed}"
    );
    assert!(
        !scrubbed.contains("sk-proj-9999999999"),
        "spoof2 bypassed: {scrubbed}"
    );
    assert!(scrubbed.contains("password=\"<REDACTED>\""), "{scrubbed}");
    assert!(scrubbed.contains("api_key='<REDACTED>'"), "{scrubbed}");
    assert!(scrubbed.contains("already=<REDACTED:jwt>"), "{scrubbed}");

    // `redact_key_value` must not skip `<REDACTED> secret <end>` spoofs.
    let kv_spoof = redact_key_value(
        "note",
        "<REDACTED> sk-proj-1234567890abcdefghijklmnop <end>",
    );
    assert!(
        !kv_spoof.contains("sk-proj-"),
        "kv spoof leaked: {kv_spoof}"
    );
    assert_eq!(
        redact_key_value("note", "<REDACTED:api_key>"),
        "<REDACTED:api_key>"
    );

    // P0 #2: `target.label`, `StorageItem.scope`, and all `StorageKind::Cookie` values redact.
    let mut snap = sample_snapshot();
    snap.target.label = "https://admin:hunter2@app.local/login?token=secret999".into();
    snap.storage.items.push(StorageItem {
        kind: StorageKind::LocalStorage,
        scope: Some("https://user:pass99@app.local:8443".into()),
        key: "theme_pref".into(),
        value: "compact".into(),
        flags: vec![],
    });
    snap.storage.items.push(StorageItem {
        kind: StorageKind::Cookie,
        scope: Some("https://user:cookiepass@app.local".into()),
        key: "locale".into(),
        value: "en-US".into(),
        flags: vec!["HttpOnly".into(), "domain=app.local".into()],
    });
    snap.storage.items.push(StorageItem {
        kind: StorageKind::Cookie,
        scope: None,
        key: "prefs".into(),
        value: "opaque-cookie-val".into(),
        flags: vec!["domain=app.local".into()],
    });

    redact_snapshot(&mut snap);
    assert!(!snap.target.label.contains("hunter2"));
    assert!(!snap.target.label.contains("secret999"));
    assert!(snap.target.label.contains("<REDACTED>"));
    for item in &snap.storage.items {
        if let Some(scope) = &item.scope {
            assert!(!scope.contains("pass99"), "scope leaked: {scope}");
            assert!(!scope.contains("cookiepass"), "scope leaked: {scope}");
        }
        if item.kind == StorageKind::Cookie {
            assert_eq!(
                item.value, "<REDACTED>",
                "cookie `{}` was not redacted",
                item.key
            );
        }
    }
}

#[test]
fn p0_denylist_handles_dot_dotdot_and_scheduled_task_names() {
    for path in [
        r"C:\Users\User\Tools\.\sing-box\config.json",
        r"C:\Users\User\Tools\foo\..\sing-box\config.json",
        r"Tools\foo\..\singbox-watch\watch.log",
        r"C:\safe\..\Tools\sing-box\.\tun.json",
    ] {
        assert!(is_denied_path(path), "expected denied path: {path}");
        assert!(
            check_path(&PathBuf::from(path)).is_err(),
            "check_path allowed: {path}"
        );
        assert!(is_denied_text(path), "is_denied_text allowed: {path}");
    }

    // Traversal *out* of Tools\sing-box into another dir should not false-positive.
    assert!(!is_denied_path(
        r"C:\Users\User\Tools\sing-box\..\other\notes.txt"
    ));

    // ADR-006 scheduled task names in `is_denied_text`.
    for cmd in [
        "sing-box-tun",
        "singbox-apps-keepalive",
        "schtasks /query /tn sing-box-tun",
        r#"schtasks /run /tn "singbox-apps-keepalive""#,
    ] {
        assert!(is_denied_text(cmd), "expected denied task text: {cmd}");
    }
}

#[test]
fn p1_p2_store_gc_overflow_and_load_snapshot_size_cap() {
    let tmp = TempDir::new().expect("tempdir");
    let t0 = DateTime::parse_from_rfc3339("2026-11-28T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let store = SnapshotStore::with_clock(tmp.path().to_path_buf(), Arc::new(FixedClock(t0)))
        .with_auto_gc(None);

    let mut snap = sample_snapshot();
    redact_snapshot(&mut snap);
    let txt = render_text(&snap, &RenderOptions::default());
    let saved = store.save(&snap, &txt).expect("save");

    // Huge `max_age_days` must neither panic nor wipe snapshots.
    for huge_days in [u64::MAX, i64::MAX as u64, 1_000_000_000_000] {
        let report = store
            .gc(GcPolicy {
                max_age_days: huge_days,
                max_bytes: 200 * 1024 * 1024,
            })
            .expect("gc with huge max_age_days");
        assert_eq!(report.removed_snapshots, 0);
        assert_eq!(report.remaining_snapshots, 1);
        assert!(saved.json_path.exists());
    }

    // `load_snapshot` must reject files exceeding MAX_FRAME_BYTES.
    let oversized_path = tmp.path().join("oversized.json");
    let oversized = vec![b' '; MAX_FRAME_BYTES + 16];
    std::fs::write(&oversized_path, &oversized).expect("write oversized");
    let err = store.load_snapshot(&oversized_path).unwrap_err();
    assert!(
        matches!(err, StoreError::InvalidPath(_)),
        "unexpected err: {err}"
    );
}

#[test]
fn p2_diff_cookies_by_domain_path_and_render_collector_truncated_notice() {
    let mut old = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    old.storage.items = vec![
        StorageItem {
            kind: StorageKind::Cookie,
            scope: None,
            key: "sid".into(),
            value: "<REDACTED>".into(),
            flags: vec!["domain=a.example.com".into(), "path=/".into()],
        },
        StorageItem {
            kind: StorageKind::Cookie,
            scope: None,
            key: "sid".into(),
            value: "<REDACTED>".into(),
            flags: vec!["domain=b.example.com".into(), "path=/admin".into()],
        },
    ];

    let mut new = old.clone();
    new.storage.items[1].flags.push("HttpOnly".into());

    let diff = diff_snapshots(&old, &new, SectionMask::all());
    assert_eq!(
        diff.storage.len(),
        1,
        "expected only b.example.com cookie to diff: {:?}",
        diff.storage
    );
    assert_eq!(diff.storage[0].kind, DiffKind::Changed);
    assert!(diff.storage[0].text.contains("b.example.com"));

    // Distinct domains with identical values/flags must not report `unchanged` when one is removed.
    let mut removed_one = old.clone();
    removed_one.storage.items.pop();
    let diff_removed = diff_snapshots(&old, &removed_one, SectionMask::all());
    assert_eq!(diff_removed.storage.len(), 1);
    assert_eq!(diff_removed.storage[0].kind, DiffKind::Removed);
    assert!(diff_removed.storage[0].text.contains("b.example.com"));

    // Collector-level truncation with 0 omitted in render must NOT emit `+0 omitted`.
    let mut trunc_snap = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    trunc_snap.ui.nodes.push(UiNode {
        id: "e1".into(),
        role: "button".into(),
        name: "OK".into(),
        value: None,
        states: vec![],
        depth: 0,
        bounds: None,
    });
    trunc_snap.ui.truncated = true;
    let rendered = render_text(
        &trunc_snap,
        &RenderOptions {
            sections: SectionMask {
                ui: true,
                logs: false,
                network: false,
                storage: false,
                metrics: false,
            },
            budget_chars: None,
            ..RenderOptions::default()
        },
    );
    assert!(
        !rendered.contains("+0 omitted"),
        "unexpected +0 omitted:\n{rendered}"
    );
    assert!(
        rendered.contains("truncated at collector cap"),
        "missing cap notice:\n{rendered}"
    );
}

#[test]
fn metrics_follow_tracker_detects_memory_leak_as_single_line_and_ignores_noise() {
    use appsnap_core::{
        MetricsAlertKind, MetricsFollowConfig, MetricsFollowTracker, ProcessMetricsSample,
    };

    let mb = 1024 * 1024;
    let mut tracker = MetricsFollowTracker::new(MetricsFollowConfig::default());
    let mut alerts = Vec::new();

    // 20 samples ramping steadily from 10 MB -> 20 MB over 9.5s (10s window).
    for i in 0..20u64 {
        let sample = ProcessMetricsSample {
            timestamp_ms: i * 500,
            process_count: 2,
            cpu_pct_tenths: Some(120),
            memory_bytes: (10 + i / 2) * mb,
            handles: Some(100),
            threads: Some(8),
            open_sockets: 2,
        };
        alerts.extend(tracker.push(sample));
    }
    assert_eq!(
        alerts.len(),
        1,
        "expected exactly one concise alert instead of sample stream, got: {alerts:?}"
    );
    assert_eq!(alerts[0].kind, MetricsAlertKind::MemoryRising);
    assert!(
        alerts[0].message.contains("memory rising"),
        "unexpected alert text: {}",
        alerts[0].message
    );

    // Oscillating memory without sustained rise must not trigger.
    let mut osc_tracker = MetricsFollowTracker::new(MetricsFollowConfig::default());
    let mut osc_alerts = Vec::new();
    for (i, &m) in [10, 14, 10, 14, 10, 14].iter().enumerate() {
        osc_alerts.extend(osc_tracker.push(ProcessMetricsSample {
            timestamp_ms: (i as u64) * 500,
            process_count: 1,
            cpu_pct_tenths: Some(50),
            memory_bytes: m * mb,
            handles: Some(50),
            threads: Some(4),
            open_sockets: 1,
        }));
    }
    assert!(
        osc_alerts.is_empty(),
        "oscillating memory should not trigger alert: {osc_alerts:?}"
    );

    // CPU pinned above 90% emits once and recovers cleanly below 60%.
    let mut cpu_tracker = MetricsFollowTracker::new(MetricsFollowConfig::default());
    let mut cpu_alerts = Vec::new();
    for (i, &cpu) in [200, 920, 950, 980, 990, 970, 300, 250].iter().enumerate() {
        cpu_alerts.extend(cpu_tracker.push(ProcessMetricsSample {
            timestamp_ms: (i as u64) * 500,
            process_count: 1,
            cpu_pct_tenths: Some(cpu),
            memory_bytes: 20 * mb,
            handles: Some(50),
            threads: Some(4),
            open_sockets: 1,
        }));
    }
    assert_eq!(cpu_alerts.len(), 2, "got: {cpu_alerts:?}");
    assert_eq!(cpu_alerts[0].kind, MetricsAlertKind::CpuPinned);
    assert!(cpu_alerts[0].message.contains("cpu pinned"));
    assert_eq!(cpu_alerts[1].kind, MetricsAlertKind::CpuRecovered);
}

#[test]
fn metrics_section_renders_current_minmax_alerts_and_diffs() {
    use appsnap_core::{MetricsAggregator, MetricsFollowConfig, ProcessMetricsSample};

    let mb = 1024 * 1024;
    let mut agg = MetricsAggregator::new(MetricsFollowConfig::default());
    for (i, &(mem, cpu, handles, threads, sock)) in [
        (10 * mb, 100, 100, 4, 2),
        (12 * mb, 250, 110, 6, 3),
        (15 * mb, 400, 120, 6, 4),
    ]
    .iter()
    .enumerate()
    {
        agg.push(ProcessMetricsSample {
            timestamp_ms: (i as u64) * 500,
            process_count: 2,
            cpu_pct_tenths: Some(cpu),
            memory_bytes: mem,
            handles: Some(handles),
            threads: Some(threads),
            open_sockets: sock,
        });
    }

    let mut snap = Snapshot::new(
        TargetMeta {
            label: "Worker".into(),
            kind: TargetKind::Native,
            pid: Some(4242),
            ..TargetMeta::default()
        },
        "2026-12-01T08:00:00Z",
    );
    snap.metrics = agg.finish();
    assert_eq!(snap.metrics.sample_count, 3);
    assert!(snap.metrics.min.is_some());
    assert!(snap.metrics.max.is_some());

    let text = render_text(
        &snap,
        &RenderOptions {
            sections: SectionMask {
                metrics: true,
                ..SectionMask::none()
            },
            budget_chars: None,
            ..RenderOptions::default()
        },
    );
    assert!(
        text.contains("[metrics] (3 samples / 1.0s, procs=2, 1 alert)"),
        "text:\n{text}"
    );
    let mut multi_alert_snap = snap.clone();
    multi_alert_snap
        .metrics
        .alerts
        .push(appsnap_core::MetricsAlert {
            kind: appsnap_core::MetricsAlertKind::CpuPinned,
            timestamp_ms: 1000,
            message: "cpu pinned: 95.0% (3 samples / 1.0s)".into(),
        });
    let multi_text = render_text(
        &multi_alert_snap,
        &RenderOptions {
            sections: SectionMask {
                metrics: true,
                ..SectionMask::none()
            },
            budget_chars: None,
            ..RenderOptions::default()
        },
    );
    assert!(
        multi_text.contains("[metrics] (3 samples / 1.0s, procs=2, 2 alerts)"),
        "multi_text:\n{multi_text}"
    );
    assert!(text.contains("! memory rising:"), "text:\n{text}");
    assert!(
        text.contains("cpu=40.0% (min 10.0%, max 40.0%)"),
        "text:\n{text}"
    );
    assert!(
        text.contains("mem=15MB (min 10MB, max 15MB)"),
        "text:\n{text}"
    );
    assert!(
        text.contains("handles=120 (min 100, max 120)"),
        "text:\n{text}"
    );
    assert!(text.contains("threads=6 (min 4, max 6)"), "text:\n{text}");
    assert!(text.contains("sockets=4 (min 2, max 4)"), "text:\n{text}");

    // Minor jitter (<10% memory) reports `unchanged` in diff_snapshots.
    let mut jitter = snap.clone();
    if let Some(cur) = jitter.metrics.current.as_mut() {
        cur.memory_bytes += 64 * 1024;
    }
    assert_eq!(
        render_diff(&diff_snapshots(&snap, &jitter, SectionMask::all()), None),
        "unchanged"
    );

    // Meaningful jump emits `[metrics]` delta.
    let mut grown = snap.clone();
    if let Some(cur) = grown.metrics.current.as_mut() {
        cur.memory_bytes = 30 * mb;
    }
    let d = diff_snapshots(&snap, &grown, SectionMask::all());
    assert!(!d.is_unchanged());
    assert!(
        render_diff(&d, None).contains("[metrics]"),
        "diff:\n{}",
        render_diff(&d, None)
    );

    // SectionMask parses `metrics`.
    assert_eq!(
        SectionMask::from_csv("metrics").unwrap(),
        SectionMask {
            metrics: true,
            ..SectionMask::none()
        }
    );
}

#[test]
fn log_cursor_store_persists_per_agent_blocks_traversal_and_preserves_cursors_on_gc() {
    let tmp = TempDir::new().expect("tempdir");
    let clock = Arc::new(FixedClock(
        DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc),
    ));
    let store = SnapshotStore::with_clock(tmp.path().to_path_buf(), clock);
    let cursor_store = LogCursorStore::from_snapshot_store(&store);

    // Distinct agents with case/punctuation differences stay isolated.
    let id_a = sanitize_agent_id("agent-A").expect("valid id");
    let id_b = sanitize_agent_id("agent-B").expect("valid id");
    let id_lower = sanitize_agent_id("agent-a").expect("valid id");
    assert_ne!(id_a, id_b);
    assert_ne!(id_a, id_lower);

    // Unsafe agent IDs are rejected.
    for bad in ["../escape", r"dir\agent", "a/b", "bad\0id"] {
        assert!(
            sanitize_agent_id(bad).is_err(),
            "expected unsafe agent_id `{bad}` to be rejected"
        );
    }

    let mut cur_a = cursor_store.load("agent-A").expect("load empty cursor");
    assert!(cur_a.files.is_empty());
    cur_a.files.insert(
        "/tmp/app.log".to_string(),
        FileCursorState {
            path: "/tmp/app.log".to_string(),
            offset: 128,
            file_len: 128,
            head_hash: Some(11),
            tail_hash: Some(22),
        },
    );
    let saved_path = cursor_store.save(&mut cur_a).expect("save cursor");
    assert!(saved_path.exists());

    let reloaded = cursor_store.load("agent-A").expect("reload cursor");
    assert_eq!(reloaded.files["/tmp/app.log"].offset, 128);

    // Another agent sees empty state.
    let cur_b = cursor_store.load("agent-B").expect("load agent-B");
    assert!(cur_b.files.is_empty());

    // GC preserves valid cursor files while cleaning snapshots.
    let report = store.gc(GcPolicy::default()).expect("gc");
    assert_eq!(report.removed_files, 0);
    assert!(saved_path.exists());
}

#[test]
fn stream_cursor_overlap_handles_unchanged_growth_wraparound_and_reset() {
    let mk = |msg: &str| LogEntry {
        timestamp: Some("12:00:00.000".into()),
        level: LogLevel::Info,
        source: "console".into(),
        message: msg.into(),
        location: None,
    };

    let mut cur = StreamCursorState::new("cdp:test");
    let batch1 = vec![mk("one"), mk("two"), mk("three")];
    assert_eq!(cur.advance(&batch1), batch1);

    // Repeat identical batch -> empty (`unchanged`).
    assert!(cur.advance(&batch1).is_empty());

    // Appended entry -> returns only `four`.
    let batch2 = vec![mk("one"), mk("two"), mk("three"), mk("four")];
    assert_eq!(cur.advance(&batch2), vec![mk("four")]);

    // Sliding window eviction -> overlap `[three, four]` leaves `[five]`.
    let batch3 = vec![mk("three"), mk("four"), mk("five")];
    assert_eq!(cur.advance(&batch3), vec![mk("five")]);

    // Stream reset / page reload -> returns all new entries.
    let batch4 = vec![mk("reloaded-1"), mk("reloaded-2")];
    assert_eq!(cur.advance(&batch4), batch4);

    // Live `record()` retains duplicate identical lines without dropping them.
    cur.record(&[mk("reloaded-2")]);
    assert!(
        cur.advance(&[mk("reloaded-2"), mk("reloaded-2")])
            .is_empty()
    );
}

#[test]
fn render_logs_text_prioritizes_errors_and_warns_under_budget_and_redacts() {
    let mut entries = Vec::new();
    for i in 0..20 {
        entries.push(LogEntry {
            timestamp: Some(format!("14:00:{i:02}.000")),
            level: LogLevel::Info,
            source: "app.log".into(),
            message: format!("routine info message number {i} with padding text"),
            location: None,
        });
    }
    entries.push(LogEntry {
        timestamp: Some("14:00:25.000".into()),
        level: LogLevel::Warn,
        source: "app.log".into(),
        message: concat!("Authorization: Bear", "er super_secret_token_99999").into(),
        location: None,
    });
    entries.push(LogEntry {
        timestamp: Some("14:00:26.000".into()),
        level: LogLevel::Error,
        source: "app.log".into(),
        message: "Database failure sk-secretkey1234567890abcdef".into(),
        location: None,
    });

    let batch = LogBatch::from_section(
        "default",
        "files:app.log",
        LogsSection {
            entries,
            total_count: Some(22),
            truncated: false,
        },
        true,
        None,
    );
    assert!(!batch.unchanged);
    let rendered = render_logs_text(
        &batch.logs,
        batch.redacted,
        Some(260),
        MAX_VALUE_RENDER_CHARS,
    );
    assert!(rendered.chars().count() <= 260, "rendered:\n{rendered}");
    assert!(
        rendered.contains("Database failure"),
        "rendered:\n{rendered}"
    );
    assert!(rendered.contains("<REDACTED"), "rendered:\n{rendered}");
    assert!(!rendered.contains("super_secret_token_99999"));
    assert!(!rendered.contains("sk-secretkey1234567890abcdef"));
    assert!(rendered.contains("omitted"), "rendered:\n{rendered}");
}

#[test]
fn select_budgeted_log_indices_emits_error_under_tight_follow_budget() {
    let mut entries = Vec::new();
    for i in 0..20 {
        entries.push(LogEntry {
            timestamp: Some(format!("14:00:{i:02}.000")),
            level: LogLevel::Info,
            source: "app.log".into(),
            message: format!("routine info message {i} with extra padding text"),
            location: None,
        });
    }
    entries.push(LogEntry {
        timestamp: Some("14:00:25.000".into()),
        level: LogLevel::Error,
        source: "app.log".into(),
        message: "critical failure".into(),
        location: None,
    });

    let section = LogsSection {
        entries,
        total_count: Some(21),
        truncated: false,
    };
    let (selected, omitted) =
        select_budgeted_log_indices(&section, Some(90), MAX_VALUE_RENDER_CHARS);
    assert!(
        !selected.is_empty(),
        "expected ERR line to fit inside tight budget 90"
    );
    assert!(omitted > 0);
    let mut rendered_lines: Vec<String> = selected
        .iter()
        .map(|&idx| format_log_line(&section.entries[idx], MAX_VALUE_RENDER_CHARS))
        .collect();
    rendered_lines.push(format!("... (+{omitted} omitted; use --full)"));
    let rendered = rendered_lines.join("\n");
    assert!(
        rendered.contains("critical failure"),
        "rendered:\n{rendered}"
    );
    assert!(
        rendered.chars().count() <= 90,
        "exceeded budget 90 ({}):\n{rendered}",
        rendered.chars().count()
    );
}

#[test]
fn sanitize_agent_id_avoids_windows_reserved_device_names() {
    for reserved in [
        "con", "CON", "prn", "aux", "nul", "com1", "COM9", "lpt1", "LPT9", "con.foo",
    ] {
        let sanitized = sanitize_agent_id(reserved).expect("sanitize reserved");
        let stem = sanitized.split('.').next().unwrap_or(&sanitized);
        assert!(
            !matches!(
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
            ),
            "sanitized `{reserved}` still produced reserved stem `{sanitized}`"
        );
    }
}

#[test]
fn render_logs_text_with_warning_accounts_for_warn_prefix_in_budget() {
    let logs = LogsSection {
        entries: vec![LogEntry {
            timestamp: Some("12:00:00.000".into()),
            level: LogLevel::Error,
            source: "app.log".into(),
            message: "failure after rotation with a somewhat long message".into(),
            location: None,
        }],
        total_count: Some(1),
        truncated: false,
    };
    let rendered = render_logs_text_with_warning(
        &logs,
        true,
        Some("file rotated; reset cursor"),
        Some(120),
        MAX_VALUE_RENDER_CHARS,
    );
    assert!(rendered.starts_with("warn: file rotated; reset cursor\n"));
    assert!(
        rendered.chars().count() <= 120,
        "exceeded budget 120 ({}):\n{rendered}",
        rendered.chars().count()
    );
}

#[test]
fn redact_url_preserves_existing_sentinels_and_blocks_spoofed_prefixes() {
    let url = "https://user:pass@example.com/cb?token=<REDACTED:jwt>&key=<REDACTED:api_key>&spoof=<REDACTED>sk-proj-1234567890abcdefghijklmnop";
    let once = appsnap_core::redact::redact_url(url);
    assert_eq!(
        once,
        "https://<REDACTED>@example.com/cb?token=<REDACTED:jwt>&key=<REDACTED:api_key>&spoof=<REDACTED:api_key>"
    );
    let twice = appsnap_core::redact::redact_url(&once);
    assert_eq!(twice, once);
}

#[test]
fn log_grouper_normalizes_numbers_ids_timestamps_and_paths() {
    assert_eq!(
        normalize_log_message("Failed to fetch /api/user/123"),
        "Failed to fetch /api/user/<id>"
    );
    assert_eq!(
        normalize_log_message("Failed to fetch /api/user/usr_9f8e7d"),
        "Failed to fetch /api/user/<id>"
    );
    assert_eq!(
        normalize_log_message("Failed to fetch /api/user/550e8400-e29b-41d4-a716-446655440000"),
        "Failed to fetch /api/user/<id>"
    );
    assert_eq!(
        normalize_log_message("2026-12-01T12:01:03.456Z Retry 2/3 scheduled in 1500ms"),
        "<ts> Retry <num>/<num> scheduled in <num>ms"
    );
    assert_eq!(
        normalize_log_message(r"Cannot open C:\Users\alice\temp\run_1\cfg.json"),
        "Cannot open <path>"
    );
    assert_eq!(
        normalize_log_message("Cannot open /var/log/worker-9/err.log"),
        "Cannot open <path>"
    );
    assert_eq!(
        normalize_log_message("Failed to load ./dist/chunk-a1b2c3.js"),
        "Failed to load <path>"
    );
    // Distinct routes and static prose must stay separate.
    assert_ne!(
        normalize_log_message("Failed to fetch /api/orders/99"),
        normalize_log_message("Failed to fetch /api/users/99")
    );
    assert_eq!(
        normalize_log_message("TypeError: Cannot read properties of undefined"),
        "TypeError: Cannot read properties of undefined"
    );
    // Redacted sentinels must stay intact.
    assert_eq!(
        normalize_log_message("Auth failed with token=<REDACTED:jwt> for /api/user/42"),
        "Auth failed with token=<REDACTED:jwt> for /api/user/<id>"
    );
    // Regression: dotted route prefixes followed by `/` must still normalize inner IDs and UUIDs.
    assert_eq!(
        normalize_log_message("GET /api/123/v1.beta/users"),
        "GET /api/<id>/v1.beta/users"
    );
    assert_eq!(
        normalize_log_message("GET /api/456/v1.beta/users"),
        "GET /api/<id>/v1.beta/users"
    );
    assert_eq!(
        normalize_log_message(
            "GET /users/550e8400-e29b-41d4-a716-446655440000/profile.v1/settings"
        ),
        "GET /users/<id>/profile.v1/settings"
    );
}

#[test]
fn log_grouper_incremental_follow_and_redaction() {
    let mut grouper = LogGrouper::new();
    let u1 = grouper.push(LogEntry {
        timestamp: Some("12:01:03".into()),
        level: LogLevel::Error,
        source: "console".into(),
        message: "Failed to fetch /api/user/101 key=sk-proj-secret1111111111abcdef".into(),
        location: None,
    });
    assert!(u1.is_new);
    assert_eq!(u1.index, 0);
    assert_eq!(u1.count, 1);

    let u2 = grouper.push(LogEntry {
        timestamp: Some("12:04:10".into()),
        level: LogLevel::Error,
        source: "console".into(),
        message: "Failed to fetch /api/user/202 key=sk-proj-secret2222222222abcdef".into(),
        location: None,
    });
    assert!(!u2.is_new);
    assert_eq!(u2.index, 0);
    assert_eq!(u2.count, 2);

    // Different level stays in a separate group.
    let u3 = grouper.push(LogEntry {
        timestamp: Some("12:04:11".into()),
        level: LogLevel::Warn,
        source: "console".into(),
        message: "Failed to fetch /api/user/202".into(),
        location: None,
    });
    assert!(u3.is_new);
    assert_eq!(u3.index, 1);
    assert_eq!(grouper.len(), 2);
    assert_eq!(grouper.total_entries(), 3);

    let line = grouper.format_group(0, 256).expect("group 0");
    assert!(line.starts_with("ERR ×2 (12:01:03–12:04:10) [console] "));
    assert!(line.contains("Failed to fetch /api/user/<id> key=<REDACTED:api_key>"));
    assert!(line.contains("e.g. \"Failed to fetch /api/user/101 key=<REDACTED:api_key>\""));
    assert!(!line.contains("sk-proj-"));
}

#[test]
fn fixture_500_near_identical_error_lines_renders_as_single_grouped_entry_within_budget() {
    let mut snap = Snapshot::new(
        TargetMeta {
            label: "Looping Service".into(),
            kind: TargetKind::Native,
            ..TargetMeta::default()
        },
        "2026-12-01T12:10:00Z",
    );

    for i in 1..=500usize {
        let mins = 1 + (i / 60);
        let secs = i % 60;
        snap.logs.entries.push(LogEntry {
            timestamp: Some(format!("12:{mins:02}:{secs:02}")),
            level: LogLevel::Error,
            source: "console".into(),
            message: format!(
                "Failed to fetch /api/user/{i} attempt={} token=sk-proj-loopsecret{:016}",
                i % 5 + 1,
                i
            ),
            location: None,
        });
    }

    redact_snapshot(&mut snap);
    let rendered = render_text(&snap, &RenderOptions::default());

    assert!(
        rendered.chars().count() < DEFAULT_BUDGET_CHARS / 10,
        "expected well inside default budget, got {} chars:\n{rendered}",
        rendered.chars().count()
    );
    assert!(
        rendered.contains("[logs] (1 shown from 500 lines, 500 errors, 0 warn)"),
        "unexpected logs header:\n{rendered}"
    );
    assert!(
        rendered.contains("ERR ×500 (12:01:01–12:09:20) [console] Failed to fetch /api/user/<id>"),
        "missing grouped line:\n{rendered}"
    );
    assert!(
        rendered
            .contains("e.g. \"Failed to fetch /api/user/1 attempt=2 token=<REDACTED:api_key>\""),
        "missing original example:\n{rendered}"
    );
    assert!(!rendered.contains("omitted; use --full"));
    assert!(!rendered.contains("sk-proj-loopsecret"));
}

#[test]
fn diff_snapshots_collapses_repeated_logs_and_reports_count_deltas() {
    let make_entry = |i: usize| LogEntry {
        timestamp: Some(format!("12:{:02}:{:02}", 1 + i / 60, i % 60)),
        level: LogLevel::Error,
        source: "console".into(),
        message: format!("Failed to fetch /api/user/{i}"),
        location: None,
    };

    let mut old = Snapshot::new(TargetMeta::default(), "2026-12-01T12:02:00Z");
    old.logs.entries = (1..=5).map(make_entry).collect();

    let mut new = Snapshot::new(TargetMeta::default(), "2026-12-01T12:07:00Z");
    new.logs.entries = (1..=340).map(make_entry).collect();

    let diff = diff_snapshots(&old, &new, SectionMask::all());
    assert_eq!(
        diff.logs.len(),
        1,
        "expected 1 grouped diff line: {:?}",
        diff.logs
    );
    assert_eq!(diff.logs[0].kind, DiffKind::Changed);
    assert!(diff.logs[0].text.contains("ERR ×5 -> ×340"));
    assert!(diff.logs[0].text.contains("Failed to fetch /api/user/<id>"));

    // 500 brand-new near-identical lines diff as a single `+` entry.
    let empty = Snapshot::new(TargetMeta::default(), "2026-12-01T12:00:00Z");
    let mut burst = Snapshot::new(TargetMeta::default(), "2026-12-01T12:10:00Z");
    burst.logs.entries = (1..=500).map(make_entry).collect();
    let burst_diff = diff_snapshots(&empty, &burst, SectionMask::all());
    assert_eq!(burst_diff.logs.len(), 1);
    assert_eq!(burst_diff.logs[0].kind, DiffKind::Added);
    assert!(burst_diff.logs[0].text.contains("ERR ×500"));

    // Single uncollapsed lines differing in a number still report Changed rather than hiding.
    let mut single_a = Snapshot::new(TargetMeta::default(), "2026-12-01T12:00:00Z");
    single_a.logs.entries.push(LogEntry {
        timestamp: Some("12:00:00".into()),
        level: LogLevel::Info,
        source: "stdout".into(),
        message: "Listening on port 3000".into(),
        location: None,
    });
    let mut single_b = single_a.clone();
    single_b.logs.entries[0].message = "Listening on port 4000".into();
    let single_diff = diff_snapshots(&single_a, &single_b, SectionMask::all());
    assert_eq!(single_diff.logs.len(), 1);
    assert_eq!(single_diff.logs[0].kind, DiffKind::Changed);
    assert!(single_diff.logs[0].text.contains("3000"));
    assert!(single_diff.logs[0].text.contains("4000"));

    // Exact identical groups (count > 1) with identical timestamps report unchanged.
    assert!(diff_snapshots(&burst, &burst, SectionMask::all()).is_unchanged());

    // Sliding window with identical count (> 1) and shifted timestamps formats count once.
    let mut win_a = Snapshot::new(TargetMeta::default(), "2026-12-01T12:02:00Z");
    win_a.logs.entries = (1..=5).map(make_entry).collect();
    let mut win_b = Snapshot::new(TargetMeta::default(), "2026-12-01T12:05:00Z");
    win_b.logs.entries = (10..=14).map(make_entry).collect();
    let win_diff = diff_snapshots(&win_a, &win_b, SectionMask::all());
    assert_eq!(win_diff.logs.len(), 1);
    assert_eq!(win_diff.logs[0].kind, DiffKind::Changed);
    assert!(
        win_diff.logs[0]
            .text
            .contains("ERR ×5 (12:01:01–12:01:05 -> 12:01:10–12:01:14)")
    );
    assert!(!win_diff.logs[0].text.contains("×5 -> ×5"));

    // group_log_entries preserves exact text for count == 1.
    let singles = group_log_entries(&single_a.logs.entries);
    assert_eq!(singles.len(), 1);
    assert!(!singles[0].is_collapsed());
    assert_eq!(
        format_log_group(&singles[0], 256),
        "12:00:00 INF [stdout] Listening on port 3000"
    );
}

fn log(message: &str, timestamp: Option<&str>) -> LogEntry {
    LogEntry {
        timestamp: timestamp.map(Into::into),
        level: LogLevel::Info,
        source: "server".into(),
        message: message.into(),
        location: None,
    }
}

fn log_snapshot(entries: Vec<LogEntry>) -> Snapshot {
    let mut snap = Snapshot::new(TargetMeta::default(), "2026-12-26T12:00:00Z");
    snap.logs.entries = entries;
    snap
}

fn logs_only() -> SectionMask {
    SectionMask {
        logs: true,
        ..SectionMask::none()
    }
}

#[test]
fn log_groups_keep_different_status_codes_apart() {
    for (message, normalized) in [
        ("GET /api/users 200", "GET /api/users 200"),
        (
            "GET /api/users 500 in 12ms",
            "GET /api/users 500 in <num>ms",
        ),
        (
            "10.0.0.1 \"GET /a/b HTTP/1.1\" 404 1532",
            "<ip> \"GET /a/b HTTP/1.1\" 404 <num>",
        ),
        (
            "request failed: status=503 try 7",
            "request failed: status=503 try <num>",
        ),
        (
            "Server returned 401 after 30 s",
            "Server returned 401 after <num> s",
        ),
        (
            "worker 7 exited with exit code 1",
            "worker <num> exited with exit code 1",
        ),
        // These numbers don't say what happened.
        ("Delete item 42", "Delete item <num>"),
        ("verification code 834201", "verification code <num>"),
        ("GET /api/users/500", "GET /api/users/<id>"),
    ] {
        assert_eq!(normalize_log_message(message), normalized, "{message}");
    }

    let snap = log_snapshot(vec![
        log("GET /api/users 200", None),
        log("GET /api/users 500", None),
        log("GET /api/users 200", None),
    ]);
    let text = render_text(&snap, &RenderOptions::default());
    assert!(
        text.contains("INF ×2 [server] GET /api/users 200"),
        "{text}"
    );
    assert!(text.contains("INF [server] GET /api/users 500"), "{text}");
}

#[test]
fn full_output_and_follow_selection_keep_every_log_line() {
    let snap = log_snapshot((1..=20).map(|i| log(&format!("tick {i}"), None)).collect());
    let full = render_text(
        &snap,
        &RenderOptions {
            sections: logs_only(),
            budget_chars: None,
            ..RenderOptions::default()
        },
    );
    assert!(
        full.contains("[logs] (20 shown, 0 errors, 0 warn)"),
        "{full}"
    );
    assert!(
        full.contains("tick 1\n") && full.contains("tick 20"),
        "{full}"
    );

    // Indices point into `entries`, so they must not refer to groups.
    let (selected, omitted) = select_budgeted_log_indices(&snap.logs, Some(10_000), 256);
    assert_eq!(selected, (0..20).collect::<Vec<_>>());
    assert_eq!(omitted, 0);

    let collapsed = render_logs_text(&snap.logs, true, Some(10_000), 256);
    assert!(
        collapsed.starts_with("[logs] (1 shown from 20 lines, "),
        "{collapsed}"
    );
}

#[test]
fn budgeted_groups_count_omitted_lines_and_prefer_the_newest_group() {
    // "heartbeat" starts first but is also the newest line.
    let mut entries = vec![log("heartbeat 1", None)];
    for name in ["alpha", "bravo", "charlie", "delta", "echo", "foxtrot"] {
        for i in 0..10 {
            entries.push(log(
                &format!("{name} finished step {i} of the nightly job"),
                None,
            ));
        }
    }
    entries.push(log("heartbeat 2", None));
    let snap = log_snapshot(entries);
    let text = render_logs_text(&snap.logs, true, Some(420), 256);
    assert!(text.chars().count() <= 420, "{text}");
    assert!(text.contains("×2 [server] heartbeat <num>"), "{text}");
    let shown = text.lines().filter(|l| l.starts_with("INF ")).count();
    assert!(shown < 7, "{text}");
    let omitted = 62 - 2 - (shown - 1) * 10;
    assert!(
        text.contains(&format!("({shown} shown / 7 groups from 62 lines")),
        "{text}"
    );
    assert!(text.contains(&format!("(+{omitted} omitted")), "{text}");
}

#[test]
fn log_diff_reports_new_content_in_a_group_of_the_same_size() {
    let diff = |a: &[&str], b: &[&str]| {
        let snap = |m: &[&str], ts| log_snapshot(m.iter().map(|m| log(m, ts)).collect());
        diff_snapshots(
            &snap(a, Some("12:00:00")),
            &snap(b, Some("12:00:05")),
            logs_only(),
        )
        .logs
    };
    // The same lines captured again, later.
    assert!(diff(&["job 1 done", "job 2 done"], &["job 1 done", "job 2 done"]).is_empty());

    let changed = diff(&["job 1 done", "job 2 done"], &["job 1 done", "job 3 done"]);
    assert_eq!(changed.len(), 1);
    assert_eq!(changed[0].kind, DiffKind::Changed);
    assert!(
        changed[0].text.contains("e.g. \"job 3 done\""),
        "{changed:?}"
    );

    let grown = diff(&["job 1 done"], &["job 1 done", "job 2 done"]);
    assert_eq!(grown.len(), 1);
    assert!(grown[0].text.contains("×1 -> ×2"), "{grown:?}");
    assert!(grown[0].text.contains("e.g. \"job 2 done\""), "{grown:?}");

    let gone = diff(&["job 1 done", "job 2 done"], &["other"]);
    assert_eq!(gone[0].kind, DiffKind::Removed);
    assert_eq!(gone[1].kind, DiffKind::Added);
}
