use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use appsnap_core::{
    CollectorError, LogEntry, LogLevel, NetRequest, Snapshot, SnapshotStore, SocketEntry,
    StorageItem, StorageKind, TargetDescriptor, TargetKind, TargetMeta, UiNode,
};
use appsnap_mcp::{
    CaptureRequest, INVALID_PARAMS, INVALID_REQUEST, METHOD_NOT_FOUND, McpBackend, McpServer,
    PARSE_ERROR, PROTOCOL_VERSION, ServerConfig, serve_io,
};
use serde_json::{Value, json};
use tempfile::TempDir;

#[derive(Default)]
struct MockState {
    targets: Vec<TargetDescriptor>,
    snapshot: Option<Snapshot>,
    capture_err: Option<String>,
    last_cdp_ports: Vec<u16>,
    last_request: Option<CaptureRequest>,
    capture_calls: usize,
}

#[derive(Clone, Default)]
struct MockBackend {
    state: Arc<Mutex<MockState>>,
}

impl MockBackend {
    fn new(targets: Vec<TargetDescriptor>, snapshot: Snapshot) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockState {
                targets,
                snapshot: Some(snapshot),
                ..MockState::default()
            })),
        }
    }

    fn set_snapshot(&self, snapshot: Snapshot) {
        self.state.lock().unwrap().snapshot = Some(snapshot);
    }

    fn set_capture_error(&self, msg: impl Into<String>) {
        self.state.lock().unwrap().capture_err = Some(msg.into());
    }

    fn last_request(&self) -> Option<CaptureRequest> {
        self.state.lock().unwrap().last_request.clone()
    }

    fn last_cdp_ports(&self) -> Vec<u16> {
        self.state.lock().unwrap().last_cdp_ports.clone()
    }
}

impl McpBackend for MockBackend {
    fn list_targets(&self, cdp_ports: &[u16]) -> Result<Vec<TargetDescriptor>, CollectorError> {
        let mut guard = self.state.lock().unwrap();
        guard.last_cdp_ports = cdp_ports.to_vec();
        Ok(guard.targets.clone())
    }

    fn capture_snapshot(&self, request: &CaptureRequest) -> Result<Snapshot, CollectorError> {
        let mut guard = self.state.lock().unwrap();
        guard.last_request = Some(request.clone());
        guard.capture_calls += 1;
        if let Some(err) = guard.capture_err.as_deref() {
            return Err(CollectorError::TargetNotFound(err.to_string()));
        }
        guard
            .snapshot
            .clone()
            .ok_or_else(|| CollectorError::TargetNotFound("no snapshot configured".into()))
    }
}

fn sample_snapshot(captured_at: &str) -> Snapshot {
    let mut snap = Snapshot::new(
        TargetMeta {
            label: "Acme Dashboard".into(),
            kind: TargetKind::Hybrid,
            pid: Some(18420),
            exe: Some(r"C:\Apps\Acme\acme.exe".into()),
            url: Some("http://localhost:3000/orders?token=secret_query_val".into()),
            title: Some("Orders — Acme".into()),
            viewport: Some((1440, 900)),
            focus_ref: Some("e2".into()),
            memory_bytes: Some(142 * 1024 * 1024),
            extra: BTreeMap::new(),
        },
        captured_at,
    );

    snap.ui.nodes = vec![
        UiNode {
            id: "e1".into(),
            role: "heading".into(),
            name: "Orders".into(),
            value: None,
            states: vec![],
            depth: 0,
            bounds: None,
        },
        UiNode {
            id: "e2".into(),
            role: "input".into(),
            name: "Search orders".into(),
            value: Some("ORD-99".into()),
            states: vec!["focused".into()],
            depth: 0,
            bounds: None,
        },
        UiNode {
            id: "e3".into(),
            role: "password".into(),
            name: "Admin Password".into(),
            value: Some("hunter2-super-secret".into()),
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
            message: concat!(
                "Auth failed with Bear",
                "er eyJ",
                "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123456"
            )
            .into(),
            location: None,
        },
        LogEntry {
            timestamp: Some("14:02:12.400".into()),
            level: LogLevel::Info,
            source: "stdout".into(),
            message: "GET /api/orders -> 200".into(),
            location: None,
        },
    ];

    let mut headers = BTreeMap::new();
    headers.insert(
        "Authorization".into(),
        concat!("Bear", "er supersecretvalue12345").into(),
    );
    snap.network.requests = vec![NetRequest {
        method: "GET".into(),
        url: "http://localhost:3000/api/orders?api_key=sk-1234567890abcdef123456".into(),
        status: Some(200),
        duration_ms: Some(34),
        bytes: Some(4200),
        failed: false,
        error: None,
        headers,
        body_preview: Some(concat!(r#"{"access_key": "AKIA"#, r#"IOSFODNN7EXAMPLE"}"#).into()),
    }];
    snap.network.sockets = vec![SocketEntry {
        proto: "tcp".into(),
        state: "LISTEN".into(),
        local: "127.0.0.1:3000".into(),
        remote: None,
        pid: 18420,
    }];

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
            value: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWRtaW4ifQ.sigVALUE987654"
                .into(),
            flags: vec![],
        },
        StorageItem {
            kind: StorageKind::Cookie,
            scope: None,
            key: "session_id".into(),
            value: "sess_live_abcdef999999".into(),
            flags: vec!["HttpOnly".into(), "SameSite=Lax".into()],
        },
    ];
    // Deliberately mark unredacted so tests prove `appsnap-mcp` enforces redaction itself.
    snap.redacted = false;
    snap
}

fn sample_targets() -> Vec<TargetDescriptor> {
    vec![
        TargetDescriptor {
            id: "cdp:9222/tab1".into(),
            kind: TargetKind::Cdp,
            title: "Acme Dashboard".into(),
            detail: "http://localhost:3000/orders".into(),
            pid: Some(18420),
            cdp_endpoint: Some("http://127.0.0.1:9222".into()),
        },
        // ADR-006 denied targets injected on purpose to verify MCP filters them out.
        TargetDescriptor {
            id: "native:999".into(),
            kind: TargetKind::Native,
            title: "sing-box.exe".into(),
            detail: r"C:\Tools\sing-box\sing-box.exe".into(),
            pid: Some(999),
            cdp_endpoint: None,
        },
        TargetDescriptor {
            id: "native:1000".into(),
            kind: TargetKind::Native,
            title: "Proxy Tray".into(),
            detail: "proxy-tray.exe".into(),
            pid: Some(1000),
            cdp_endpoint: None,
        },
    ]
}

fn make_temp_store() -> (TempDir, SnapshotStore) {
    let dir = TempDir::new().unwrap();
    let store = SnapshotStore::new(dir.path().to_path_buf());
    (dir, store)
}

fn run_ndjson(backend: &dyn McpBackend, store: &SnapshotStore, lines: &[&str]) -> Vec<Value> {
    let input = format!("{}\n", lines.join("\n"));
    let mut output = Vec::new();
    serve_io(backend, store, Cursor::new(input), &mut output).unwrap();
    let out_str = String::from_utf8(output).unwrap();
    out_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON-RPC response line"))
        .collect()
}

fn extract_tool_text(resp: &Value) -> &str {
    resp["result"]["content"][0]["text"]
        .as_str()
        .expect("tool text content")
}

#[test]
fn handshake_ping_and_tools_list() {
    let (_dir, store) = make_temp_store();
    let backend = MockBackend::new(sample_targets(), sample_snapshot("2026-11-28T03:00:00Z"));

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "0.1" }
        }
    })
    .to_string();
    let initialized_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    })
    .to_string();
    let ping_req = json!({
        "jsonrpc": "2.0",
        "id": "ping-1",
        "method": "ping"
    })
    .to_string();
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list"
    })
    .to_string();

    let responses = run_ndjson(
        &backend,
        &store,
        &[&init_req, &initialized_notif, &ping_req, &list_req],
    );

    // Notification must not produce a response -> exactly 3 responses.
    assert_eq!(responses.len(), 3);

    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(responses[0]["result"]["serverInfo"]["name"], "appsnap");
    assert!(responses[0]["result"]["capabilities"]["tools"].is_object());

    assert_eq!(responses[1]["id"], "ping-1");
    assert_eq!(responses[1]["result"], json!({}));

    assert_eq!(responses[2]["id"], 2);
    let tools = responses[2]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "appsnap_targets",
            "appsnap_see",
            "appsnap_capture",
            "appsnap_diff",
            "appsnap_logs"
        ]
    );
    for tool in tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert!(!tool["description"].as_str().unwrap().is_empty());
    }

    // Unknown protocol version falls back to server's default PROTOCOL_VERSION.
    let mut server = McpServer::new(&backend, &store);
    let fallback = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "initialize",
            "params": { "protocolVersion": "1999-01-01" }
        }))
        .unwrap();
    assert_eq!(fallback["result"]["protocolVersion"], PROTOCOL_VERSION);
    assert!(server.is_initialized());
}

#[test]
fn targets_filters_adr006_and_supports_text_and_json() {
    let (_dir, store) = make_temp_store();
    let backend = MockBackend::new(sample_targets(), sample_snapshot("2026-11-28T03:00:00Z"));
    let mut server = McpServer::new(&backend, &store);

    let text_resp = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "appsnap_targets",
                "arguments": { "cdp_ports": [9222, 9229] }
            }
        }))
        .unwrap();
    assert!(text_resp["result"].get("isError").is_none());
    let text = extract_tool_text(&text_resp);
    assert!(text.contains("Acme Dashboard"));
    assert!(!text.contains("sing-box"));
    assert!(!text.contains("proxy-tray"));
    assert_eq!(backend.last_cdp_ports(), vec![9222, 9229]);

    let json_resp = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "appsnap_targets",
                "arguments": { "format": "json" }
            }
        }))
        .unwrap();
    let parsed: Vec<TargetDescriptor> =
        serde_json::from_str(extract_tool_text(&json_resp)).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].title, "Acme Dashboard");
}

#[test]
fn see_redacts_by_default_respects_budget_and_forwards_options() {
    let (_dir, store) = make_temp_store();
    let backend = MockBackend::new(sample_targets(), sample_snapshot("2026-11-28T03:00:00Z"));
    let mut server = McpServer::new(&backend, &store);

    // 1. Default call: redaction ON, all sections rendered compactly.
    let resp = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": {
                    "target": "Acme",
                    "cdp": "127.0.0.1:9222",
                    "pid": 18420,
                    "watch_ms": 250,
                    "include_bodies": true,
                    "log_paths": ["C:\\logs\\acme.log"],
                    "storage_dirs": ["C:\\data\\acme"],
                    "timeout_ms": 3000
                }
            }
        }))
        .unwrap();
    let text = extract_tool_text(&resp);
    assert!(text.contains("# appsnap v1"));
    assert!(text.contains("[ui]"));
    assert!(text.contains("[logs]"));
    assert!(text.contains("[network]"));
    assert!(text.contains("[storage]"));
    assert!(text.contains("<REDACTED:jwt>"));
    assert!(text.contains("<REDACTED>"));
    assert!(!text.contains("hunter2-super-secret"));
    assert!(!text.contains("sess_live_abcdef999999"));
    assert!(!text.contains("sigVALUE987654"));
    assert!(!text.contains("secret_query_val"));
    assert!(!text.contains("sk-1234567890abcdef123456"));
    assert!(!text.contains(concat!("AKIA", "IOSFODNN7EXAMPLE")));
    assert!(!text.contains("WARNING: redaction disabled"));

    let req = backend.last_request().unwrap();
    assert_eq!(req.target.as_deref(), Some("Acme"));
    assert_eq!(req.cdp_endpoint.as_deref(), Some("127.0.0.1:9222"));
    assert!(!req.allow_remote_cdp);
    assert_eq!(req.pid, Some(18420));
    assert_eq!(req.options.watch_ms, 250);
    assert!(req.options.include_bodies);
    assert!(req.options.redact);
    assert_eq!(req.options.timeout_ms, 3000);
    assert_eq!(
        req.options.log_paths,
        vec![PathBuf::from(r"C:\logs\acme.log")]
    );
    assert_eq!(
        req.options.storage_dirs,
        vec![PathBuf::from(r"C:\data\acme")]
    );

    // 2. Tight budget enforces truncation within budget.
    let tight = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": {
                    "target": "Acme",
                    "budget": 300
                }
            }
        }))
        .unwrap();
    assert!(extract_tool_text(&tight).chars().count() <= 300);

    // 3. Explicit redact: false emits warning and retains raw values.
    let unredacted = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": {
                    "target": "Acme",
                    "sections": ["storage"],
                    "redact": false
                }
            }
        }))
        .unwrap();
    let unredacted_text = extract_tool_text(&unredacted);
    assert!(unredacted_text.contains("[WARNING: redaction disabled]"));
    assert!(unredacted_text.contains("sess_live_abcdef999999"));
    assert!(!unredacted_text.contains("[ui]"));
}

#[test]
fn capture_see_diff_and_appsnap_diff_round_trip() {
    let (_dir, store) = make_temp_store();
    let base_snap = sample_snapshot("2026-11-28T03:00:00Z");
    let backend = MockBackend::new(sample_targets(), base_snap.clone());
    let mut server = McpServer::new(&backend, &store);

    // 1. `appsnap_see` with `diff: true` before any capture notes missing baseline AND saves baseline.
    let no_base = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": { "target": "Acme", "diff": true }
            }
        }))
        .unwrap();
    let no_base_text = extract_tool_text(&no_base);
    assert!(no_base_text.contains("no previous snapshot"));
    assert!(no_base_text.contains("saved baseline"));
    assert_eq!(store.list_history(None).unwrap().len(), 1);

    // 1b. Immediate repeat `appsnap_see(diff: true)` with identical state -> "unchanged" (without duplicate save).
    let mut same_after_base = base_snap.clone();
    same_after_base.captured_at = "2026-11-28T03:00:30Z".into();
    backend.set_snapshot(same_after_base);
    let unchanged_base = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": { "target": "Acme", "diff": true }
            }
        }))
        .unwrap();
    assert_eq!(extract_tool_text(&unchanged_base), "unchanged");
    assert_eq!(store.list_history(None).unwrap().len(), 1);

    // 2. `appsnap_capture` saves `.json` + `.txt` and returns paths + 1-line summary.
    backend.set_snapshot(base_snap.clone());
    let cap1 = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "appsnap_capture",
                "arguments": { "target": "Acme" }
            }
        }))
        .unwrap();
    let cap1_text = extract_tool_text(&cap1);
    assert!(cap1_text.contains("saved: "));
    assert!(cap1_text.contains("json: "));
    assert!(cap1_text.contains("summary: \"Acme Dashboard\" (cdp+native)"));

    let history1 = store.list_history(None).unwrap();
    assert_eq!(history1.len(), 2);
    let saved_txt = std::fs::read_to_string(history1[0].txt_path.as_ref().unwrap()).unwrap();
    assert!(saved_txt.contains("<REDACTED:jwt>"));
    assert!(!saved_txt.contains("sess_live_abcdef999999"));

    // 3. `appsnap_see(diff: true)` with identical app state (different timestamp/mem) -> "unchanged".
    let mut same_state = base_snap.clone();
    same_state.captured_at = "2026-11-28T03:01:00Z".into();
    same_state.target.memory_bytes = Some(160 * 1024 * 1024);
    backend.set_snapshot(same_state);

    let unchanged_resp = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": { "target": "Acme", "diff": true }
            }
        }))
        .unwrap();
    assert_eq!(extract_tool_text(&unchanged_resp), "unchanged");

    // 4. Mutate app state -> `appsnap_see(diff: true)` emits `+`/`~` delta.
    let mut mutated = base_snap;
    mutated.captured_at = "2026-11-28T03:02:00Z".into();
    mutated.ui.nodes[1].value = Some("ORD-100".into());
    mutated.storage.items[0].value = "light".into();
    mutated.logs.entries.push(LogEntry {
        timestamp: Some("14:03:00.000".into()),
        level: LogLevel::Error,
        source: "pageerror".into(),
        message: "HTTP 502 Bad Gateway".into(),
        location: None,
    });
    backend.set_snapshot(mutated);

    let delta_resp = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": { "target": "Acme", "diff": true }
            }
        }))
        .unwrap();
    let delta_text = extract_tool_text(&delta_resp);
    assert!(delta_text.contains("[ui]"));
    assert!(delta_text.contains("ORD-100"));
    assert!(delta_text.contains("[logs]"));
    assert!(delta_text.contains("HTTP 502 Bad Gateway"));
    assert!(delta_text.contains("[storage]"));
    assert!(delta_text.contains("light"));

    // 4b. Because `appsnap_see(diff: true)` saved the changed snapshot as the new latest,
    //     another `appsnap_see(diff: true)` with the same mutated state returns "unchanged".
    let unchanged_after_delta = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": { "target": "Acme", "diff": true }
            }
        }))
        .unwrap();
    assert_eq!(extract_tool_text(&unchanged_after_delta), "unchanged");

    // 5. Capture second snapshot as JSON metadata, then run `appsnap_diff` by ID and by file path.
    let cap2 = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "appsnap_capture",
                "arguments": { "target": "Acme", "json": true }
            }
        }))
        .unwrap();
    let cap2_meta: Value = serde_json::from_str(extract_tool_text(&cap2)).unwrap();
    let id1 = history1[0].id.clone();
    let id2 = cap2_meta["id"].as_str().unwrap().to_string();
    assert_ne!(id1, id2);

    // Diff by ID (storage section only).
    let diff_by_id = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "appsnap_diff",
                "arguments": {
                    "old": id1,
                    "new": id2,
                    "sections": "storage"
                }
            }
        }))
        .unwrap();
    let diff_id_text = extract_tool_text(&diff_by_id);
    assert!(diff_id_text.contains("[storage]"));
    assert!(diff_id_text.contains("light"));
    assert!(!diff_id_text.contains("[ui]"));

    // Diff identical snapshot against itself -> "unchanged".
    let diff_same = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "appsnap_diff",
                "arguments": { "old": id2, "new": id2 }
            }
        }))
        .unwrap();
    assert_eq!(extract_tool_text(&diff_same), "unchanged");

    // Diff two `.txt` file paths directly (text-line fallback).
    let txt1 = history1[0]
        .txt_path
        .as_ref()
        .unwrap()
        .to_string_lossy()
        .to_string();
    let txt2 = cap2_meta["txt_path"].as_str().unwrap().to_string();
    let diff_txt = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "appsnap_diff",
                "arguments": { "old": txt1, "new": txt2 }
            }
        }))
        .unwrap();
    let diff_txt_out = extract_tool_text(&diff_txt);
    assert!(diff_txt_out.contains("ORD-100"));
    assert!(diff_txt_out.contains("HTTP 502 Bad Gateway"));

    // Arbitrary non-snapshot files must be rejected by `appsnap_diff` (prevents file exfiltration).
    let secret_file = _dir.path().join("private_key.pem");
    std::fs::write(
        &secret_file,
        concat!("-----BEGIN ", "PRIVATE KEY-----\nTOPSECRET\n"),
    )
    .unwrap();
    let refused_file = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "appsnap_diff",
                "arguments": {
                    "old": secret_file.to_string_lossy(),
                    "new": txt2
                }
            }
        }))
        .unwrap();
    assert_eq!(refused_file["result"]["isError"], true);
    let refused_msg = extract_tool_text(&refused_file);
    assert!(refused_msg.contains("not a valid appsnap snapshot"));
    assert!(!refused_msg.contains("TOPSECRET"));
}

#[test]
fn strict_jsonrpc_errors_and_tool_validation() {
    let (_dir, store) = make_temp_store();
    let backend = MockBackend::new(sample_targets(), sample_snapshot("2026-11-28T03:00:00Z"));
    let mut server = McpServer::new(&backend, &store);

    // Parse error (-32700).
    let parse_err = server.handle_raw("{not valid json").unwrap();
    assert_eq!(parse_err["error"]["code"], PARSE_ERROR);
    assert_eq!(parse_err["id"], Value::Null);

    // Non-object request (-32600).
    let non_obj = server.handle_raw("[1, 2, 3]").unwrap();
    assert_eq!(non_obj["error"]["code"], INVALID_REQUEST);

    // Wrong jsonrpc version (-32600).
    let bad_ver = server
        .handle_value(json!({ "jsonrpc": "1.0", "id": 1, "method": "ping" }))
        .unwrap();
    assert_eq!(bad_ver["error"]["code"], INVALID_REQUEST);
    assert_eq!(bad_ver["id"], 1);

    // Invalid id type (-32600).
    let bad_id = server
        .handle_value(json!({ "jsonrpc": "2.0", "id": null, "method": "ping" }))
        .unwrap();
    assert_eq!(bad_id["error"]["code"], INVALID_REQUEST);

    // Unknown method (-32601).
    let unknown_method = server
        .handle_value(json!({ "jsonrpc": "2.0", "id": 5, "method": "resources/list" }))
        .unwrap();
    assert_eq!(unknown_method["error"]["code"], METHOD_NOT_FOUND);
    assert_eq!(unknown_method["id"], 5);

    // Unknown notification -> None.
    assert!(
        server
            .handle_value(json!({ "jsonrpc": "2.0", "method": "notifications/custom" }))
            .is_none()
    );

    // Unknown tool -> -32602.
    let unknown_tool = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": "appsnap_unknown", "arguments": {} }
        }))
        .unwrap();
    assert_eq!(unknown_tool["error"]["code"], INVALID_PARAMS);
    assert_eq!(unknown_tool["id"], 6);

    // Invalid tool arguments (bad section, budget 0, missing required diff args, unknown arg) -> -32602.
    for (id, name, arguments) in [
        (10, "appsnap_see", json!({ "sections": "not_a_section" })),
        (11, "appsnap_see", json!({ "budget": 0 })),
        (12, "appsnap_see", json!({ "bogus_key": true })),
        (13, "appsnap_diff", json!({ "old": "snap1" })),
        (14, "appsnap_targets", json!({ "cdp_ports": [0] })),
        (15, "appsnap_logs", json!({ "agent_id": "../evil" })),
        (16, "appsnap_logs", json!({ "agent_id": "   " })),
        (17, "appsnap_logs", json!({ "bogus_key": true })),
    ] {
        let resp = server
            .handle_value(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": arguments }
            }))
            .unwrap();
        assert_eq!(
            resp["error"]["code"], INVALID_PARAMS,
            "expected -32602 for case id={id}: {resp}"
        );
    }

    // ADR-006 denied target & path return isError=true tool error without invoking unsafe access.
    let denied_see = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": { "target": "sing-box.exe" }
            }
        }))
        .unwrap();
    assert_eq!(denied_see["result"]["isError"], true);
    assert!(extract_tool_text(&denied_see).contains("ADR-006"));

    let denied_diff = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "appsnap_diff",
                "arguments": {
                    "old": r"C:\Tools\sing-box\config.json",
                    "new": r"C:\Tools\sing-box\config.json"
                }
            }
        }))
        .unwrap();
    assert_eq!(denied_diff["result"]["isError"], true);
    assert!(extract_tool_text(&denied_diff).contains("ADR-006"));

    // Backend capture error returns isError=true.
    backend.set_capture_error("window 'Missing' not found");
    let not_found = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": { "target": "Missing" }
            }
        }))
        .unwrap();
    assert_eq!(not_found["result"]["isError"], true);
    assert!(extract_tool_text(&not_found).contains("Missing"));
}

#[test]
fn bounded_stdin_reads_reject_oversized_frame_and_recover() {
    let (_dir, store) = make_temp_store();
    let backend = MockBackend::new(sample_targets(), sample_snapshot("2026-11-28T03:00:00Z"));
    let mut server = McpServer::with_config(
        &backend,
        &store,
        ServerConfig {
            max_message_bytes: 256,
            ..ServerConfig::default()
        },
    );

    let huge = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"pad":"{}"}}}}"#,
        "x".repeat(2048)
    );
    let ok_ping = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
    let stream = format!("{huge}\n{ok_ping}\n");

    let mut out = Vec::new();
    server.serve_io(Cursor::new(stream), &mut out).unwrap();
    let responses: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["error"]["code"], INVALID_REQUEST);
    assert!(
        responses[0]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("maximum size")
    );
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"], json!({}));
}

#[test]
fn content_length_framing_round_trip_and_size_cap() {
    let (_dir, store) = make_temp_store();
    let backend = MockBackend::new(sample_targets(), sample_snapshot("2026-11-28T03:00:00Z"));
    let mut server = McpServer::with_config(
        &backend,
        &store,
        ServerConfig {
            max_message_bytes: 256,
            ..ServerConfig::default()
        },
    );

    let oversized_body = format!(r#"{{"pad":"{}"}}"#, "a".repeat(300));
    let ping_body = r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#;
    let stream = format!(
        "Content-Length: {}\r\n\r\n{}Content-Length: {}\r\n\r\n{}",
        oversized_body.len(),
        oversized_body,
        ping_body.len(),
        ping_body,
    );

    let mut out = Vec::new();
    server.serve_io(Cursor::new(stream), &mut out).unwrap();
    let out_str = String::from_utf8(out).unwrap();

    // First response is oversized error (written in Newline or Content-Length; second is Content-Length).
    assert!(out_str.contains("maximum size"));
    assert!(out_str.contains("Content-Length: "));
    assert!(out_str.contains(r#""id":7"#));
    assert!(out_str.contains(r#""result":{}"#));
}

#[test]
fn content_type_before_content_length_and_invalid_headers() {
    let (_dir, store) = make_temp_store();
    let backend = MockBackend::new(sample_targets(), sample_snapshot("2026-11-28T03:00:00Z"));
    let mut server = McpServer::new(&backend, &store);

    let ping_body = r#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#;
    let missing_len_stream = "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n";
    let valid_stream = format!(
        "Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
        ping_body.len(),
        ping_body
    );

    let mut out_valid = Vec::new();
    server
        .serve_io(Cursor::new(valid_stream), &mut out_valid)
        .unwrap();
    let valid_str = String::from_utf8(out_valid).unwrap();
    assert!(valid_str.contains("Content-Length: "));
    assert!(valid_str.contains(r#""id":11"#));
    assert!(valid_str.contains(r#""result":{}"#));

    let mut out_missing = Vec::new();
    server
        .serve_io(Cursor::new(missing_len_stream), &mut out_missing)
        .unwrap();
    let missing_str = String::from_utf8(out_missing).unwrap();
    assert!(missing_str.contains("Content-Length: "));
    assert!(missing_str.contains("missing Content-Length"));
}

#[test]
fn targets_empty_hint_pid_dedup_and_cdp_adr006_refusal() {
    let (_dir, store) = make_temp_store();

    // 1. Empty targets prints helpful hint.
    let empty_backend = MockBackend::new(vec![], sample_snapshot("2026-11-28T03:00:00Z"));
    let mut empty_server = McpServer::new(&empty_backend, &store);
    let empty_resp = empty_server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "appsnap_targets", "arguments": {} }
        }))
        .unwrap();
    let empty_text = extract_tool_text(&empty_resp);
    assert!(empty_text.contains("no targets found"));
    assert!(empty_text.contains("pid"));
    assert!(empty_text.contains("cdp"));

    // 2. Detail containing `(pid N)` does not duplicate `(pid=N)`.
    let dup_targets = vec![TargetDescriptor {
        id: "native:pid-555-hwnd-0x10".into(),
        kind: TargetKind::Native,
        title: "Sample".into(),
        detail: "sample.exe (pid 555)".into(),
        pid: Some(555),
        cdp_endpoint: None,
    }];
    let dup_backend = MockBackend::new(dup_targets, sample_snapshot("2026-11-28T03:00:00Z"));
    let mut dup_server = McpServer::new(&dup_backend, &store);
    let dup_resp = dup_server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "appsnap_targets", "arguments": {} }
        }))
        .unwrap();
    let dup_text = extract_tool_text(&dup_resp);
    assert!(dup_text.contains("sample.exe (pid 555)"));
    assert!(!dup_text.contains("(pid=555)"));

    // 3. `cdp` argument matching ADR-006 denylist is refused before backend call.
    let denied_cdp = dup_server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": { "cdp": "http://127.0.0.1:9090/sing-box" }
            }
        }))
        .unwrap();
    assert_eq!(denied_cdp["result"]["isError"], true);
    assert!(extract_tool_text(&denied_cdp).contains("ADR-006"));
}

#[test]
fn appsnap_logs_since_last_unchanged_incremental_per_agent_and_redaction() {
    let dir = TempDir::new().unwrap();
    let store = SnapshotStore::new(dir.path().to_path_buf());
    let snap = sample_snapshot("2026-12-01T00:00:00Z");
    let backend = MockBackend::new(vec![], snap.clone());
    let mut server = McpServer::new(&backend, &store);

    // 1. First `appsnap_logs(since_last=true)` returns initial lines, redacted.
    let first = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "appsnap_logs",
                "arguments": {
                    "target": "Acme Dashboard",
                    "since_last": true,
                    "agent_id": "agent-1"
                }
            }
        }))
        .unwrap();
    assert_ne!(first["result"]["isError"], true);
    let first_text = extract_tool_text(&first);
    assert!(first_text.contains("[logs]"), "first:\n{first_text}");
    assert!(first_text.contains("GET /api/orders -> 200"));
    assert!(
        first_text.contains("<REDACTED:jwt>"),
        "first:\n{first_text}"
    );
    assert!(!first_text.contains("abcDEF123456"));

    // 2. Two calls in a row with no new output both return literal `unchanged`.
    for id in [2, 3] {
        let same = server
            .handle_value(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": "appsnap_logs",
                    "arguments": {
                        "target": "Acme Dashboard",
                        "since_last": true,
                        "agent_id": "agent-1"
                    }
                }
            }))
            .unwrap();
        assert_eq!(extract_tool_text(&same), "unchanged");
    }

    // 3. JSON mode when unchanged reports `unchanged: true` with empty entries.
    let same_json = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "appsnap_logs",
                "arguments": {
                    "target": "Acme Dashboard",
                    "since_last": true,
                    "agent_id": "agent-1",
                    "json": true
                }
            }
        }))
        .unwrap();
    let same_payload: Value = serde_json::from_str(extract_tool_text(&same_json)).unwrap();
    assert_eq!(same_payload["unchanged"], true);
    assert_eq!(same_payload["logs"]["entries"].as_array().unwrap().len(), 0);

    // 4. Append a new log entry -> agent-1 gets ONLY that new entry.
    let mut updated = snap.clone();
    updated.logs.entries.push(LogEntry {
        timestamp: Some("14:02:15.000".into()),
        level: LogLevel::Error,
        source: "console".into(),
        message: "New failure sk-liveapikey1234567890abcdef".into(),
        location: None,
    });
    backend.set_snapshot(updated);

    let delta = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "appsnap_logs",
                "arguments": {
                    "target": "Acme Dashboard",
                    "since_last": true,
                    "agent_id": "agent-1"
                }
            }
        }))
        .unwrap();
    let delta_text = extract_tool_text(&delta);
    assert!(delta_text.contains("New failure"), "delta:\n{delta_text}");
    assert!(
        delta_text.contains("<REDACTED:api_key>"),
        "delta:\n{delta_text}"
    );
    assert!(!delta_text.contains("sk-liveapikey1234567890abcdef"));
    assert!(
        !delta_text.contains("GET /api/orders -> 200"),
        "old line must not repeat:\n{delta_text}"
    );

    // 5. A second agent (`agent-2`) has an independent cursor and gets all 3 lines.
    let agent2 = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "appsnap_logs",
                "arguments": {
                    "target": "Acme Dashboard",
                    "since_last": true,
                    "agent_id": "agent-2"
                }
            }
        }))
        .unwrap();
    let agent2_text = extract_tool_text(&agent2);
    assert!(agent2_text.contains("GET /api/orders -> 200"));
    assert!(agent2_text.contains("New failure"));

    // 6. `since_last: false` returns full snapshot logs without advancing cursor.
    let full_logs = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "appsnap_logs",
                "arguments": {
                    "target": "Acme Dashboard",
                    "since_last": false
                }
            }
        }))
        .unwrap();
    let full_text = extract_tool_text(&full_logs);
    assert!(full_text.contains("GET /api/orders -> 200"));
    assert!(full_text.contains("New failure"));

    // 7. ADR-006 denylist blocks denied target / log_paths.
    let denied = server
        .handle_value(json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "appsnap_logs",
                "arguments": { "log_paths": [r"C:\Users\User\Tools\sing-box\proxy.log"] }
            }
        }))
        .unwrap();
    assert_eq!(denied["result"]["isError"], true);
    assert!(extract_tool_text(&denied).contains("ADR-006"));
}
