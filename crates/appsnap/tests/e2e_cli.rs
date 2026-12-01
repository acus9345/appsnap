//! End-to-end integration tests for the `appsnap` CLI binary and stdio MCP server.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use appsnap_cdp::compute_accept_key;
use serde_json::{Value, json};
use tempfile::TempDir;

const FAKE_JWT: &str =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.signaturePayloadXYZ123";
const FAKE_API_KEY: &str = "sk-testsecretkey1234567890abcdef";
const FAKE_COOKIE_VAL: &str = "sess_super_secret_cookie_987654321";

fn appsnap_cmd(store: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_appsnap"));
    cmd.env("APPSNAP_HOME", store);
    cmd
}

#[test]
fn cli_see_capture_diff_history_gc_lifecycle() {
    let tmp = TempDir::new().expect("tempdir");
    let store = tmp.path().join("store");
    let log_path = tmp.path().join("app.log");
    let storage_dir = tmp.path().join("appdata");
    fs::create_dir_all(&storage_dir).expect("mkdir appdata");

    fs::write(
        &log_path,
        format!(
            "2026-11-28 14:00:01 INFO Server listening on 127.0.0.1:3000\n\
             2026-11-28 14:00:02 WARN Authorization: Bearer {FAKE_JWT}\n\
             2026-11-28 14:00:03 ERROR Upstream call failed with key={FAKE_API_KEY}\n"
        ),
    )
    .expect("write log");
    fs::write(storage_dir.join("settings.json"), r#"{"theme":"dark"}"#).expect("write settings");

    // 1. `see` with default redaction ON.
    let out = appsnap_cmd(&store)
        .args([
            "see",
            "--log",
            log_path.to_str().unwrap(),
            "--storage-dir",
            storage_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run see");
    assert!(
        out.status.success(),
        "see failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("# appsnap v1 |"), "stdout:\n{stdout}");
    assert!(stdout.contains("[logs]"), "stdout:\n{stdout}");
    assert!(stdout.contains("[storage]"), "stdout:\n{stdout}");
    assert!(stdout.contains("settings.json"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("<REDACTED"),
        "expected redaction markers in:\n{stdout}"
    );
    assert!(!stdout.contains(FAKE_JWT), "raw JWT leaked in:\n{stdout}");
    assert!(
        !stdout.contains(FAKE_API_KEY),
        "raw API key leaked in:\n{stdout}"
    );

    // 2. `see --no-redact` emits warning header.
    let out_no_redact = appsnap_cmd(&store)
        .args([
            "see",
            "--log",
            log_path.to_str().unwrap(),
            "--sections",
            "logs",
            "--no-redact",
        ])
        .output()
        .expect("run see --no-redact");
    assert!(out_no_redact.status.success());
    let stdout_nr = String::from_utf8_lossy(&out_no_redact.stdout);
    assert!(
        stdout_nr.contains("[WARNING: redaction disabled]"),
        "stdout:\n{stdout_nr}"
    );
    assert!(stdout_nr.contains(FAKE_API_KEY));

    // 3. `capture` saves to store AND optional `--out`.
    let exported = tmp.path().join("exported.appsnap.txt");
    let cap_out = appsnap_cmd(&store)
        .args([
            "capture",
            "--log",
            log_path.to_str().unwrap(),
            "--storage-dir",
            storage_dir.to_str().unwrap(),
            "--out",
            exported.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run capture");
    assert!(
        cap_out.status.success(),
        "capture failed: {}",
        String::from_utf8_lossy(&cap_out.stderr)
    );
    let cap_json: Value = serde_json::from_slice(&cap_out.stdout).expect("parse capture json");
    let first_id = cap_json["id"].as_str().expect("id").to_string();
    let first_txt = cap_json["txt_path"].as_str().expect("txt_path").to_string();
    assert!(Path::new(&first_txt).exists());
    assert!(exported.exists());
    let exported_text = fs::read_to_string(&exported).expect("read exported");
    assert!(exported_text.starts_with("# appsnap v1 |"));
    assert!(!exported_text.contains(FAKE_JWT));

    // 4. `see --diff` when unchanged emits `unchanged`.
    let diff_same = appsnap_cmd(&store)
        .args([
            "see",
            "--log",
            log_path.to_str().unwrap(),
            "--storage-dir",
            storage_dir.to_str().unwrap(),
            "--diff",
        ])
        .output()
        .expect("run see --diff unchanged");
    assert!(diff_same.status.success());
    assert_eq!(
        String::from_utf8_lossy(&diff_same.stdout).trim(),
        "unchanged"
    );

    // 5. Mutate log file -> `see --diff` reports `+` delta and persists new latest.
    let mut f = fs::OpenOptions::new()
        .append(true)
        .open(&log_path)
        .expect("open log append");
    writeln!(f, "2026-11-28 14:00:09 ERROR Database connection lost").expect("append log");
    drop(f);

    let diff_changed = appsnap_cmd(&store)
        .args([
            "see",
            "--log",
            log_path.to_str().unwrap(),
            "--storage-dir",
            storage_dir.to_str().unwrap(),
            "--diff",
        ])
        .output()
        .expect("run see --diff changed");
    assert!(diff_changed.status.success());
    let diff_text = String::from_utf8_lossy(&diff_changed.stdout);
    assert!(diff_text.contains("[logs]"), "diff:\n{diff_text}");
    assert!(
        diff_text.contains("+ ") && diff_text.contains("Database connection lost"),
        "diff:\n{diff_text}"
    );

    // 6. Immediately re-running `see --diff` reports `unchanged` because latest was updated.
    let diff_after = appsnap_cmd(&store)
        .args([
            "see",
            "--log",
            log_path.to_str().unwrap(),
            "--storage-dir",
            storage_dir.to_str().unwrap(),
            "--diff",
        ])
        .output()
        .expect("run see --diff after");
    assert!(diff_after.status.success());
    assert_eq!(
        String::from_utf8_lossy(&diff_after.stdout).trim(),
        "unchanged"
    );

    // 7. `history --json` lists the two saved snapshots newest-first.
    let hist_out = appsnap_cmd(&store)
        .args(["history", "10", "--json"])
        .output()
        .expect("run history");
    assert!(hist_out.status.success());
    let history: Vec<Value> = serde_json::from_slice(&hist_out.stdout).expect("parse history json");
    assert_eq!(history.len(), 2, "history: {history:?}");
    let newest_id = history[0]["id"].as_str().expect("newest id").to_string();
    assert_ne!(newest_id, first_id);

    // 8. `diff <old_id> <new_id>` compares stored JSON snapshots; text diff works on `.txt`.
    let cli_diff = appsnap_cmd(&store)
        .args(["diff", &first_id, &newest_id])
        .output()
        .expect("run diff by ids");
    assert!(cli_diff.status.success());
    let cli_diff_str = String::from_utf8_lossy(&cli_diff.stdout);
    assert!(
        cli_diff_str.contains("Database connection lost"),
        "diff:\n{cli_diff_str}"
    );

    let txt_same = appsnap_cmd(&store)
        .args(["diff", &first_txt, exported.to_str().unwrap()])
        .output()
        .expect("run text diff");
    assert!(txt_same.status.success());
    assert_eq!(
        String::from_utf8_lossy(&txt_same.stdout).trim(),
        "unchanged"
    );

    // 8b. `diff` rejects non-appsnap plain-text files and `:` snapshot IDs.
    let bogus_txt = tmp.path().join("notes.txt");
    fs::write(&bogus_txt, "not an appsnap snapshot\nTOPSECRET\n").expect("write bogus txt");
    let bad_diff = appsnap_cmd(&store)
        .args(["diff", bogus_txt.to_str().unwrap(), &first_txt])
        .output()
        .expect("run diff on non-appsnap txt");
    assert!(
        !bad_diff.status.success(),
        "expected non-appsnap txt refusal"
    );
    let bad_diff_err = String::from_utf8_lossy(&bad_diff.stderr);
    assert!(
        bad_diff_err.contains("not a valid appsnap snapshot"),
        "stderr: {bad_diff_err}"
    );
    assert!(!bad_diff_err.contains("TOPSECRET"));

    let bad_ads = appsnap_cmd(&store)
        .args(["diff", "snap:stream", &first_txt])
        .output()
        .expect("run diff with colon id");
    assert!(!bad_ads.status.success(), "expected colon id refusal");

    // 8c. `native:pid-<N>-hwnd-0x<hex>` routing resolves cleanly without invalid target id error.
    let native_id = format!("native:pid-{}-hwnd-0x1234", std::process::id());
    let native_see = appsnap_cmd(&store)
        .args(["see", &native_id, "--sections", "network"])
        .output()
        .expect("run see with native hwnd id");
    assert!(
        native_see.status.success(),
        "see {native_id} failed: {}",
        String::from_utf8_lossy(&native_see.stderr)
    );
    let native_stdout = String::from_utf8_lossy(&native_see.stdout);
    assert!(
        native_stdout.starts_with("# appsnap v1 |"),
        "stdout:\n{native_stdout}"
    );

    // 9. `gc --days 0 --max-mb 0 --json` evicts all snapshots cleanly.
    let gc_out = appsnap_cmd(&store)
        .args(["gc", "--days", "0", "--max-mb", "0", "--json"])
        .output()
        .expect("run gc");
    assert!(gc_out.status.success());
    let gc_json: Value = serde_json::from_slice(&gc_out.stdout).expect("parse gc json");
    assert_eq!(gc_json["removed_snapshots"].as_u64(), Some(2));
    assert_eq!(gc_json["remaining_snapshots"].as_u64(), Some(0));
}

#[test]
fn cli_mock_loopback_cdp_capture_targets_and_redaction() {
    let tmp = TempDir::new().expect("tempdir");
    let store = tmp.path().join("store");
    let server = MockCdpServer::start();
    let port_str = server.port().to_string();

    // 1. `appsnap targets --cdp <port> --json` lists the mock page and excludes ADR-006 target.
    let targets_out = appsnap_cmd(&store)
        .args(["targets", "--cdp", &port_str, "--json"])
        .output()
        .expect("run targets");
    assert!(
        targets_out.status.success(),
        "targets failed: {}",
        String::from_utf8_lossy(&targets_out.stderr)
    );
    let targets: Vec<Value> = serde_json::from_slice(&targets_out.stdout).expect("targets json");
    assert!(
        targets
            .iter()
            .any(|t| t["id"].as_str() == Some("cdp:PAGE-ACME")),
        "expected cdp:PAGE-ACME in {targets:?}"
    );
    assert!(
        !targets.iter().any(|t| {
            t["title"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("sing-box")
        }),
        "ADR-006 target leaked into targets: {targets:?}"
    );

    // 2. `appsnap see --cdp <port> --watch 40` captures all 4 sections and redacts secrets.
    let see_out = appsnap_cmd(&store)
        .args(["see", "--cdp", &port_str, "--watch", "40"])
        .output()
        .expect("run see --cdp");
    assert!(
        see_out.status.success(),
        "see --cdp failed: {}",
        String::from_utf8_lossy(&see_out.stderr)
    );
    let text = String::from_utf8_lossy(&see_out.stdout);
    assert!(text.contains("target: \"Acme Dashboard\""), "text:\n{text}");
    assert!(text.contains("kind: cdp"), "text:\n{text}");
    assert!(text.contains("[ui]"), "text:\n{text}");
    assert!(text.contains("Export CSV"), "text:\n{text}");
    assert!(text.contains("[logs]"), "text:\n{text}");
    assert!(
        text.contains("HTTP 502 from /api/orders/99"),
        "text:\n{text}"
    );
    assert!(text.contains("[network]"), "text:\n{text}");
    assert!(text.contains("FAIL 502"), "text:\n{text}");
    assert!(text.contains("[storage]"), "text:\n{text}");
    assert!(
        text.contains("auth_token = <REDACTED:jwt>"),
        "text:\n{text}"
    );
    assert!(text.contains("session_id = <REDACTED>"), "text:\n{text}");
    assert!(!text.contains(FAKE_JWT), "raw JWT leaked:\n{text}");
    assert!(
        !text.contains(FAKE_COOKIE_VAL),
        "raw cookie leaked:\n{text}"
    );

    // 3. `cdp:http://127.0.0.1:<port>` routing + `--section ui,storage`.
    let routed = appsnap_cmd(&store)
        .args([
            "see",
            &format!("cdp:http://127.0.0.1:{}", server.port()),
            "--section",
            "ui,storage",
        ])
        .output()
        .expect("run see cdp:...");
    assert!(
        routed.status.success(),
        "see cdp:... failed: {}",
        String::from_utf8_lossy(&routed.stderr)
    );
    let routed_text = String::from_utf8_lossy(&routed.stdout);
    assert!(routed_text.contains("[ui]"));
    assert!(routed_text.contains("[storage]"));
    assert!(!routed_text.contains("[logs]"));
    assert!(!routed_text.contains("[network]"));

    // 4. Loopback guard refuses non-loopback CDP endpoint by default.
    let remote = appsnap_cmd(&store)
        .args(["see", "--cdp", "http://198.51.100.1:9222"])
        .output()
        .expect("run remote cdp");
    assert!(!remote.status.success(), "expected remote CDP refusal");
    let err = String::from_utf8_lossy(&remote.stderr);
    assert!(
        err.to_ascii_lowercase().contains("loopback"),
        "expected loopback error, got: {err}"
    );

    // 5. Hybrid `cdp+native` capture combining mock CDP server with this test process's PID
    //    (verifies CDP UI/logs/requests/storage + Native PID/memory/listening socket).
    let my_pid = std::process::id().to_string();
    let hybrid_out = appsnap_cmd(&store)
        .args(["see", "--cdp", &port_str, "--pid", &my_pid, "--watch", "40"])
        .output()
        .expect("run hybrid see");
    assert!(
        hybrid_out.status.success(),
        "hybrid see failed: {}",
        String::from_utf8_lossy(&hybrid_out.stderr)
    );
    let hybrid_text = String::from_utf8_lossy(&hybrid_out.stdout);
    assert!(
        hybrid_text.contains("kind: cdp+native"),
        "expected hybrid kind:\n{hybrid_text}"
    );
    assert!(
        hybrid_text.contains(&format!("pid: {my_pid}")),
        "expected pid:\n{hybrid_text}"
    );
    assert!(
        hybrid_text.contains("Export CSV"),
        "expected CDP UI:\n{hybrid_text}"
    );
    assert!(
        hybrid_text.contains("FAIL 502"),
        "expected CDP network request:\n{hybrid_text}"
    );
    assert!(
        hybrid_text.contains(&format!("127.0.0.1:{port_str}")),
        "expected native listening socket for mock server:\n{hybrid_text}"
    );
    assert!(
        !hybrid_text.contains(FAKE_JWT) && !hybrid_text.contains(FAKE_COOKIE_VAL),
        "secrets leaked in hybrid capture:\n{hybrid_text}"
    );

    server.shutdown();
}

#[test]
fn cli_run_captures_child_logs_and_redacts() {
    let tmp = TempDir::new().expect("tempdir");
    let store = tmp.path().join("store");

    // 1. Capture on child exit with stdout + stderr tee and secret redaction.
    let script = format!("echo app booted successfully & echo ERROR auth_token={FAKE_JWT} 1>&2");
    let out = appsnap_cmd(&store)
        .args(["run", "--", "cmd", "/C", &script])
        .output()
        .expect("run appsnap run");
    assert!(
        out.status.success(),
        "appsnap run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("# appsnap v1 |"), "stdout:\n{stdout}");
    assert!(stdout.contains("exit_code=\"0\""), "stdout:\n{stdout}");
    assert!(stdout.contains("[logs]"), "stdout:\n{stdout}");
    assert!(
        stdout.contains("app booted successfully"),
        "stdout:\n{stdout}"
    );
    assert!(stdout.contains("<REDACTED:jwt>"), "stdout:\n{stdout}");
    assert!(!stdout.contains(FAKE_JWT), "raw JWT leaked:\n{stdout}");

    // 2. Capture while running via `--watch` + `--out` and clean child termination.
    let out_file = tmp.path().join("watched.appsnap.txt");
    let watched = appsnap_cmd(&store)
        .args([
            "run",
            "--watch",
            "150",
            "--quiet",
            "--out",
            out_file.to_str().unwrap(),
            "--",
            "cmd",
            "/C",
            "echo live-before-wait & ping -n 2 127.0.0.1 >nul",
        ])
        .output()
        .expect("run appsnap run --watch");
    assert!(
        watched.status.success(),
        "appsnap run --watch failed: {}",
        String::from_utf8_lossy(&watched.stderr)
    );
    assert!(out_file.exists(), "expected --out file to be written");
    let saved_text = fs::read_to_string(&out_file).expect("read out_file");
    assert!(saved_text.starts_with("# appsnap v1 |"));
    assert!(
        saved_text.contains("live-before-wait"),
        "saved:\n{saved_text}"
    );
}

#[test]
fn cli_adr006_refuses_denied_targets_paths_and_run() {
    let tmp = TempDir::new().expect("tempdir");
    let store = tmp.path().join("store");

    let cases: &[&[&str]] = &[
        &["see", "sing-box.exe"],
        &["see", "singbox-watch.exe"],
        &["see", "proxy-tray.exe"],
        &["see", "--log", r"C:\Tools\sing-box\proxy.log"],
        &["see", "--storage-dir", r"C:\Tools\singbox-watch"],
        &["run", "--", "sing-box.exe", "version"],
    ];

    for argv in cases {
        let out = appsnap_cmd(&store)
            .args(*argv)
            .output()
            .expect("run denied command");
        assert!(
            !out.status.success(),
            "expected ADR-006 refusal for {argv:?}, stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("ADR-006") || stderr.to_ascii_lowercase().contains("refused"),
            "expected ADR-006 error message for {argv:?}, got: {stderr}"
        );
    }
}

#[test]
fn cli_mcp_stdio_roundtrip() {
    let tmp = TempDir::new().expect("tempdir");
    let store = tmp.path().join("store");
    let server = MockCdpServer::start();

    let mut child = appsnap_cmd(&store)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn appsnap mcp");

    let mut stdin = child.stdin.take().expect("mcp stdin");
    let stdout = child.stdout.take().expect("mcp stdout");
    let mut reader = BufReader::new(stdout);

    let send_and_read = |stdin: &mut std::process::ChildStdin,
                         reader: &mut BufReader<std::process::ChildStdout>,
                         msg: Value|
     -> Value {
        let line = serde_json::to_string(&msg).expect("serialize rpc");
        writeln!(stdin, "{line}").expect("write rpc");
        stdin.flush().expect("flush rpc");
        let mut resp_line = String::new();
        let n = reader.read_line(&mut resp_line).expect("read rpc");
        assert!(n > 0, "unexpected EOF from appsnap mcp");
        serde_json::from_str(&resp_line).expect("parse rpc response")
    };

    // 1. initialize
    let init = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "e2e-test", "version": "0.1" }
            }
        }),
    );
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert!(init["result"]["capabilities"]["tools"].is_object());

    // 2. notifications/initialized (no response expected)
    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    )
    .expect("write initialized notification");
    stdin.flush().expect("flush");

    // 3. tools/list
    let list = send_and_read(
        &mut stdin,
        &mut reader,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    );
    let tools = list["result"]["tools"].as_array().expect("tools array");
    let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    assert_eq!(
        tool_names,
        vec![
            "appsnap_targets",
            "appsnap_see",
            "appsnap_capture",
            "appsnap_diff"
        ]
    );

    // 4. tools/call appsnap_targets
    let targets_call = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "appsnap_targets",
                "arguments": {
                    "cdp_ports": [server.port()],
                    "format": "json"
                }
            }
        }),
    );
    assert_ne!(targets_call["result"]["isError"], json!(true));
    let targets_text = targets_call["result"]["content"][0]["text"]
        .as_str()
        .expect("targets text");
    assert!(targets_text.contains("cdp:PAGE-ACME"));
    assert!(!targets_text.to_ascii_lowercase().contains("sing-box"));

    // 5. tools/call appsnap_capture against mock CDP server
    let endpoint = format!("http://127.0.0.1:{}", server.port());
    let cap_call = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "appsnap_capture",
                "arguments": {
                    "cdp": endpoint,
                    "json": true
                }
            }
        }),
    );
    assert_ne!(cap_call["result"]["isError"], json!(true));
    let cap_payload: Value = serde_json::from_str(
        cap_call["result"]["content"][0]["text"]
            .as_str()
            .expect("capture content"),
    )
    .expect("capture payload json");
    let snap_id = cap_payload["id"].as_str().expect("saved id").to_string();
    assert_eq!(cap_payload["redacted"], json!(true));

    // 6. tools/call appsnap_see with diff=true against saved snapshot -> unchanged
    let see_diff = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": {
                    "cdp": endpoint,
                    "diff": true
                }
            }
        }),
    );
    assert_ne!(see_diff["result"]["isError"], json!(true));
    let see_text = see_diff["result"]["content"][0]["text"]
        .as_str()
        .expect("see text");
    assert_eq!(see_text.trim(), "unchanged");

    // 7. tools/call appsnap_diff on the same snapshot ID -> unchanged
    let diff_call = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "appsnap_diff",
                "arguments": {
                    "old": snap_id,
                    "new": snap_id
                }
            }
        }),
    );
    assert_ne!(diff_call["result"]["isError"], json!(true));
    assert_eq!(
        diff_call["result"]["content"][0]["text"]
            .as_str()
            .expect("diff text")
            .trim(),
        "unchanged"
    );

    // 8. tools/call appsnap_see on ADR-006 denied target -> tool error
    let denied_call = send_and_read(
        &mut stdin,
        &mut reader,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "appsnap_see",
                "arguments": { "target": "sing-box.exe" }
            }
        }),
    );
    assert_eq!(denied_call["result"]["isError"], json!(true));
    let denied_text = denied_call["result"]["content"][0]["text"]
        .as_str()
        .expect("denied text");
    assert!(denied_text.contains("ADR-006"));

    // Close stdin and verify clean exit.
    drop(stdin);
    let status = child.wait().expect("wait appsnap mcp");
    assert!(status.success(), "appsnap mcp exited with {status:?}");

    server.shutdown();
}

// ---------------------------------------------------------------------------
// Minimal loopback mock CDP HTTP + RFC 6455 WebSocket server for E2E tests
// ---------------------------------------------------------------------------

struct MockCdpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockCdpServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock cdp");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking mock cdp");
        let port = listener.local_addr().expect("local_addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let conn_count = Arc::new(AtomicUsize::new(0));

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = conn_count.fetch_add(1, Ordering::Relaxed);
                        thread::spawn(move || {
                            let _ = handle_mock_cdp_conn(stream, port);
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }

    fn port(&self) -> u16 {
        self.port
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MockCdpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_mock_cdp_conn(mut stream: TcpStream, port: u16) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;

    let (req_line, headers) = read_http_request(&mut stream)?;
    let path = req_line.split_whitespace().nth(1).unwrap_or("/");

    if path.starts_with("/json/list") || path == "/json" {
        let body = serde_json::to_string(&json!([
            {
                "id": "PAGE-ACME",
                "type": "page",
                "title": "Acme Dashboard",
                "url": "http://localhost:3000/orders",
                "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/PAGE-ACME")
            },
            {
                "id": "PAGE-DENIED",
                "type": "page",
                "title": "sing-box proxy dashboard",
                "url": "http://127.0.0.1:9090/sing-box",
                "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/PAGE-DENIED")
            }
        ]))
        .unwrap();
        write_http_json(&mut stream, &body)?;
        return Ok(());
    }

    if path.starts_with("/json/version") {
        let body = serde_json::to_string(&json!({
            "Browser": "MockChrome/1.0",
            "Protocol-Version": "1.3",
            "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/browser/mock")
        }))
        .unwrap();
        write_http_json(&mut stream, &body)?;
        return Ok(());
    }

    // WebSocket upgrade for `/devtools/page/PAGE-ACME`
    let ws_key = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    let accept = compute_accept_key(ws_key);
    let upgrade = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(upgrade.as_bytes())?;
    stream.flush()?;

    while let Some(msg) = read_ws_text_frame(&mut stream)? {
        let req: Value = match serde_json::from_str(&msg) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let id = req["id"].as_u64().unwrap_or(0);
        let method = req["method"].as_str().unwrap_or("");

        match method {
            "Runtime.enable" => {
                send_ws_text(&mut stream, &json!({ "id": id, "result": {} }))?;
                send_ws_text(
                    &mut stream,
                    &json!({
                        "method": "Runtime.consoleAPICalled",
                        "params": {
                            "type": "error",
                            "timestamp": 1732761731209.0,
                            "args": [{ "type": "string", "value": "HTTP 502 from /api/orders/99" }]
                        }
                    }),
                )?;
            }
            "Network.enable" => {
                send_ws_text(&mut stream, &json!({ "id": id, "result": {} }))?;
                send_ws_text(
                    &mut stream,
                    &json!({
                        "method": "Network.requestWillBeSent",
                        "params": {
                            "requestId": "req-1",
                            "timestamp": 1.0,
                            "request": {
                                "method": "GET",
                                "url": "http://localhost:3000/api/orders/99",
                                "headers": { "Authorization": format!("Bearer {FAKE_JWT}") }
                            }
                        }
                    }),
                )?;
                send_ws_text(
                    &mut stream,
                    &json!({
                        "method": "Network.responseReceived",
                        "params": {
                            "requestId": "req-1",
                            "timestamp": 1.112,
                            "response": {
                                "url": "http://localhost:3000/api/orders/99",
                                "status": 502,
                                "statusText": "Bad Gateway",
                                "headers": { "Content-Type": "application/json" }
                            }
                        }
                    }),
                )?;
                send_ws_text(
                    &mut stream,
                    &json!({
                        "method": "Network.loadingFinished",
                        "params": {
                            "requestId": "req-1",
                            "timestamp": 1.112,
                            "encodedDataLength": 248.0
                        }
                    }),
                )?;
            }
            "Accessibility.getFullAXTree" => {
                send_ws_text(
                    &mut stream,
                    &json!({
                        "id": id,
                        "result": {
                            "nodes": [
                                {
                                    "nodeId": "1",
                                    "role": { "value": "RootWebArea" },
                                    "name": { "value": "Acme Dashboard" },
                                    "childIds": ["2", "3"]
                                },
                                {
                                    "nodeId": "2",
                                    "role": { "value": "button" },
                                    "name": { "value": "Export CSV" },
                                    "properties": [{ "name": "disabled", "value": { "value": true } }]
                                },
                                {
                                    "nodeId": "3",
                                    "role": { "value": "alert" },
                                    "name": { "value": "Failed to load order #99 (502)" }
                                }
                            ]
                        }
                    }),
                )?;
            }
            "Runtime.evaluate" => {
                let expr = req["params"]["expression"].as_str().unwrap_or("");
                let val = if expr.contains("innerWidth") {
                    json!({
                        "url": "http://localhost:3000/orders",
                        "title": "Acme Dashboard",
                        "width": 1440,
                        "height": 900
                    })
                } else if expr.contains("localStorage") {
                    json!(
                        serde_json::to_string(&json!({
                            "local": [
                                ["theme", "dark"],
                                ["auth_token", FAKE_JWT]
                            ],
                            "session": [
                                ["draft_search", "ORD-99"]
                            ]
                        }))
                        .unwrap()
                    )
                } else if expr.contains("performance.getEntriesByType") {
                    json!([])
                } else {
                    json!(null)
                };
                send_ws_text(
                    &mut stream,
                    &json!({ "id": id, "result": { "result": { "value": val } } }),
                )?;
            }
            "Network.getCookies" => {
                send_ws_text(
                    &mut stream,
                    &json!({
                        "id": id,
                        "result": {
                            "cookies": [
                                {
                                    "name": "session_id",
                                    "value": FAKE_COOKIE_VAL,
                                    "domain": "localhost",
                                    "httpOnly": true,
                                    "sameSite": "Lax"
                                }
                            ]
                        }
                    }),
                )?;
            }
            "IndexedDB.requestDatabaseNames" => {
                send_ws_text(
                    &mut stream,
                    &json!({ "id": id, "result": { "databaseNames": [] } }),
                )?;
            }
            "CacheStorage.requestCacheNames" => {
                send_ws_text(
                    &mut stream,
                    &json!({ "id": id, "result": { "caches": [] } }),
                )?;
            }
            _ => {
                send_ws_text(&mut stream, &json!({ "id": id, "result": {} }))?;
            }
        }
    }

    Ok(())
}

fn read_http_request(stream: &mut TcpStream) -> std::io::Result<(String, Vec<(String, String)>)> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") && buf.len() < 8192 {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let req_line = lines.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok((req_line, headers))
}

fn write_http_json(stream: &mut TcpStream, body: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn send_ws_text(stream: &mut TcpStream, payload: &Value) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(payload).unwrap();
    let mut header = Vec::with_capacity(10);
    header.push(0x81); // FIN + Text
    if bytes.len() < 126 {
        header.push(bytes.len() as u8);
    } else if bytes.len() <= u16::MAX as usize {
        header.push(126);
        header.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    }
    stream.write_all(&header)?;
    stream.write_all(&bytes)?;
    stream.flush()
}

fn read_ws_text_frame(stream: &mut TcpStream) -> std::io::Result<Option<String>> {
    let mut head = [0u8; 2];
    if let Err(err) = stream.read_exact(&mut head) {
        if matches!(
            err.kind(),
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::WouldBlock
        ) {
            return Ok(None);
        }
        return Err(err);
    }
    let opcode = head[0] & 0x0F;
    let masked = (head[1] & 0x80) != 0;
    let mut len = u64::from(head[1] & 0x7F);
    if len == 126 {
        let mut ext = [0u8; 2];
        stream.read_exact(&mut ext)?;
        len = u64::from(u16::from_be_bytes(ext));
    } else if len == 127 {
        let mut ext = [0u8; 8];
        stream.read_exact(&mut ext)?;
        len = u64::from_be_bytes(ext);
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask)?;
    }
    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload)?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    if opcode == 0x8 {
        return Ok(None); // Close frame
    }
    Ok(Some(String::from_utf8_lossy(&payload).into_owned()))
}

#[test]
fn cli_metrics_snapshot_watch_run_and_adr006_refusal() {
    let tmp = TempDir::new().expect("tempdir");
    let store = tmp.path().join("store");
    let my_pid = std::process::id().to_string();

    // 1. `appsnap see --pid <pid> --sections metrics --watch 120` renders `[metrics]` with min/max.
    let see_out = appsnap_cmd(&store)
        .args([
            "see",
            "--pid",
            &my_pid,
            "--sections",
            "metrics",
            "--watch",
            "120",
        ])
        .output()
        .expect("run see metrics");
    assert!(
        see_out.status.success(),
        "see metrics failed: {}",
        String::from_utf8_lossy(&see_out.stderr)
    );
    let see_text = String::from_utf8_lossy(&see_out.stdout);
    assert!(see_text.contains("[metrics]"), "stdout:\n{see_text}");
    assert!(see_text.contains("mem="), "stdout:\n{see_text}");
    assert!(see_text.contains("min "), "stdout:\n{see_text}");
    assert!(see_text.contains("max "), "stdout:\n{see_text}");
    assert!(see_text.contains("handles="), "stdout:\n{see_text}");
    assert!(see_text.contains("threads="), "stdout:\n{see_text}");
    assert!(see_text.contains("sockets="), "stdout:\n{see_text}");

    // 2. `appsnap metrics --pid <pid> --watch 100` works standalone.
    let metrics_out = appsnap_cmd(&store)
        .args(["metrics", "--pid", &my_pid, "--watch", "100"])
        .output()
        .expect("run metrics");
    assert!(
        metrics_out.status.success(),
        "metrics failed: {}",
        String::from_utf8_lossy(&metrics_out.stderr)
    );
    let metrics_text = String::from_utf8_lossy(&metrics_out.stdout);
    assert!(
        metrics_text.contains("[metrics]"),
        "stdout:\n{metrics_text}"
    );

    // 3. `appsnap run --watch 250` collects `[metrics]` alongside `[logs]`.
    let run_out = appsnap_cmd(&store)
        .args([
            "run",
            "--watch",
            "250",
            "--quiet",
            "--",
            "cmd",
            "/C",
            "echo metrics-run-ok & ping -n 2 127.0.0.1 >nul",
        ])
        .output()
        .expect("run appsnap run --watch");
    assert!(
        run_out.status.success(),
        "run failed: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_text = String::from_utf8_lossy(&run_out.stdout);
    assert!(run_text.contains("[metrics]"), "stdout:\n{run_text}");
    assert!(run_text.contains("mem="), "stdout:\n{run_text}");

    // 4. ADR-006 refusal on `appsnap metrics sing-box.exe`.
    let denied = appsnap_cmd(&store)
        .args(["metrics", "sing-box.exe"])
        .output()
        .expect("run denied metrics");
    assert!(!denied.status.success());
    let err = String::from_utf8_lossy(&denied.stderr);
    assert!(
        err.contains("ADR-006") || err.to_ascii_lowercase().contains("refused"),
        "expected ADR-006 error, got: {err}"
    );
}
