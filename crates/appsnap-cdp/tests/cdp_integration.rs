//! Integration tests for `appsnap-cdp` using an in-process mock loopback HTTP +
//! RFC 6455 WebSocket CDP server.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use appsnap_cdp::{
    CdpCollector, CdpCollectorConfig, CdpEndpoint, CdpLogStream, compute_accept_key,
    discover_cdp_targets, fetch_cdp_version, list_cdp_targets,
};
use appsnap_core::{
    CaptureOptions, Collector, CollectorError, LogLevel, RenderOptions, SectionMask, Snapshot,
    StorageKind, TargetKind, TargetMeta, render_json, render_text, run_collectors,
};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// Minimal in-process mock HTTP + RFC 6455 WebSocket CDP server
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum MockMode {
    Full,
    DomFallback,
    FragmentedWithPing,
    StallRpc,
    StallHttp,
    SpoofedRemoteWs,
    OversizedWsFrame,
    OversizedHttpBody,
    VersionFallbackOnly,
    UserinfoInPageUrl,
}

struct MockCdpServer {
    port: u16,
    stop: Arc<AtomicBool>,
    pong_count: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockCdpServer {
    fn start(mode: MockMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback mock server");
        listener
            .set_nonblocking(true)
            .expect("set_nonblocking on listener");
        let port = listener.local_addr().expect("local_addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let pong_count = Arc::new(AtomicUsize::new(0));

        let stop_flag = Arc::clone(&stop);
        let pongs = Arc::clone(&pong_count);
        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let p = port;
                        let pongs_conn = Arc::clone(&pongs);
                        let stop_conn = Arc::clone(&stop_flag);
                        thread::spawn(move || {
                            handle_connection(stream, p, mode, pongs_conn, stop_conn);
                        });
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            stop,
            pong_count,
            handle: Some(handle),
        }
    }

    fn http_endpoint(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn ws_endpoint(&self) -> String {
        format!("ws://127.0.0.1:{}/devtools/page/PAGE1", self.port)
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

fn handle_connection(
    mut stream: TcpStream,
    port: u16,
    mode: MockMode,
    pong_count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    if mode == MockMode::StallHttp {
        let end = Instant::now() + Duration::from_secs(2);
        while Instant::now() < end && !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(20));
        }
        return;
    }

    let Some((req_line, headers)) = read_http_request(&mut stream) else {
        return;
    };
    let path = req_line.split_whitespace().nth(1).unwrap_or("/");

    if headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"))
    {
        let Some(ws_key) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
            .map(|(_, v)| v.as_str())
        else {
            return;
        };
        let accept = compute_accept_key(ws_key);
        let upgrade_resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        if stream.write_all(upgrade_resp.as_bytes()).is_err() {
            return;
        }
        handle_ws_session(stream, mode, pong_count, stop);
        return;
    }

    match path {
        "/json/list" => {
            if mode == MockMode::OversizedHttpBody {
                let huge = format!("[{}]", " ".repeat(20_000));
                send_http_json(&mut stream, &huge, false);
                return;
            }
            if mode == MockMode::SpoofedRemoteWs {
                let body = json!([
                    {
                        "id": "EVIL1",
                        "type": "page",
                        "title": "Spoofed Remote",
                        "url": "http://127.0.0.1:3000/app",
                        "webSocketDebuggerUrl": "ws://192.0.2.50:9222/devtools/page/EVIL1"
                    }
                ])
                .to_string();
                send_http_json(&mut stream, &body, false);
                return;
            }
            if mode == MockMode::VersionFallbackOnly {
                send_http_json(&mut stream, "[]", false);
                return;
            }
            let body = json!([
                {
                    "id": "PAGE1",
                    "type": "page",
                    "title": "Orders — Acme",
                    "url": "http://localhost:3000/orders?api_key=sk-supersecretkey1234567890",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/PAGE1")
                },
                {
                    "id": "DENIED1",
                    "type": "page",
                    "title": "sing-box.exe control panel",
                    "url": "http://127.0.0.1:9090/Tools/sing-box/ui",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/DENIED1")
                },
                {
                    "id": "SW1",
                    "type": "service_worker",
                    "title": "sw.js",
                    "url": "http://localhost:3000/sw.js",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/page/SW1")
                }
            ])
            .to_string();
            // Exercise chunked transfer encoding on /json/list!
            send_http_json(&mut stream, &body, true);
        }
        "/json/version" => {
            let body = json!({
                "Browser": "MockChrome/132.0",
                "Protocol-Version": "1.3",
                "User-Agent": "MockChrome",
                "V8-Version": "13.2",
                "webSocketDebuggerUrl": format!("ws://127.0.0.1:{port}/devtools/browser/B1")
            })
            .to_string();
            send_http_json(&mut stream, &body, false);
        }
        _ => {
            let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, Vec<(String, String)>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 16384 {
            return None;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.split("\r\n");
    let req_line = lines.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Some((req_line, headers))
}

fn send_http_json(stream: &mut TcpStream, body: &str, chunked: bool) {
    if chunked {
        let bytes = body.as_bytes();
        let mid = bytes.len() / 2;
        let part1 = &bytes[..mid];
        let part2 = &bytes[mid..];
        let mut resp = Vec::new();
        resp.extend_from_slice(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        );
        resp.extend_from_slice(format!("{:x}\r\n", part1.len()).as_bytes());
        resp.extend_from_slice(part1);
        resp.extend_from_slice(b"\r\n");
        resp.extend_from_slice(format!("{:x}\r\n", part2.len()).as_bytes());
        resp.extend_from_slice(part2);
        resp.extend_from_slice(b"\r\n0\r\n\r\n");
        let _ = stream.write_all(&resp);
    } else {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
    }
}

fn handle_ws_session(
    mut stream: TcpStream,
    mode: MockMode,
    pong_count: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
) {
    let mut sent_watch_events = false;

    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Some((opcode, payload)) = read_client_ws_frame(&mut stream) else {
            break;
        };
        match opcode {
            0x8 => {
                let _ = write_server_ws_frame(&mut stream, true, 0x8, &[]);
                break;
            }
            0xA => {
                pong_count.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            0x1 => {}
            _ => continue,
        }

        let Ok(req) = serde_json::from_slice::<Value>(&payload) else {
            continue;
        };
        let id = req.get("id").and_then(Value::as_u64).unwrap_or(0);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        if mode == MockMode::OversizedWsFrame && method == "Accessibility.getFullAXTree" {
            let huge_payload = vec![b'x'; 20_000];
            let _ = write_server_ws_frame(&mut stream, true, 0x1, &huge_payload);
            return;
        }

        if mode == MockMode::StallRpc && method == "Accessibility.getFullAXTree" {
            let end = Instant::now() + Duration::from_secs(2);
            while Instant::now() < end && !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(20));
            }
            return;
        }

        match method {
            "Runtime.enable" => {
                send_ws_json(&mut stream, &json!({ "id": id, "result": {} }));
                // Push a buffered console error immediately upon Runtime.enable
                send_ws_json(
                    &mut stream,
                    &json!({
                        "method": "Runtime.consoleAPICalled",
                        "params": {
                            "type": "error",
                            "timestamp": 1732761731204.0,
                            "args": [
                                { "type": "string", "value": concat!("TypeError: Cannot read properties of undefined Bear", "er mysecrettokenvalue12345") }
                            ],
                            "stackTrace": {
                                "callFrames": [
                                    { "url": "http://localhost:3000/app.js", "lineNumber": 41, "columnNumber": 12 }
                                ]
                            }
                        }
                    }),
                );
            }
            "Log.enable" => {
                send_ws_json(&mut stream, &json!({ "id": id, "result": {} }));
                send_ws_json(
                    &mut stream,
                    &json!({
                        "method": "Log.entryAdded",
                        "params": {
                            "entry": {
                                "source": "network",
                                "level": "warning",
                                "text": "Retry 1/3 scheduled in 1000ms",
                                "timestamp": 1732761731310.0,
                                "url": "http://localhost:3000/api/orders/99"
                            }
                        }
                    }),
                );
            }
            "Network.enable" => {
                send_ws_json(&mut stream, &json!({ "id": id, "result": {} }));
                if !sent_watch_events {
                    sent_watch_events = true;
                    // Push live network events + an async pageerror shortly after
                    send_ws_json(
                        &mut stream,
                        &json!({
                            "method": "Network.requestWillBeSent",
                            "params": {
                                "requestId": "req-502",
                                "timestamp": 100.100,
                                "request": {
                                    "method": "GET",
                                    "url": "http://localhost:3000/api/orders/99?token=supersecretqueryval",
                                    "headers": {
                                        "Authorization": concat!("Bear", "er eyJ", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signaturepart123"),
                                        "Accept": "application/json"
                                    }
                                }
                            }
                        }),
                    );
                    send_ws_json(
                        &mut stream,
                        &json!({
                            "method": "Network.responseReceived",
                            "params": {
                                "requestId": "req-502",
                                "timestamp": 100.200,
                                "response": {
                                    "url": "http://localhost:3000/api/orders/99?token=supersecretqueryval",
                                    "status": 502,
                                    "statusText": "Bad Gateway",
                                    "headers": {
                                        "Set-Cookie": "session_id=rawcookievalue123"
                                    },
                                    "encodedDataLength": 248
                                }
                            }
                        }),
                    );
                    send_ws_json(
                        &mut stream,
                        &json!({
                            "method": "Network.loadingFinished",
                            "params": {
                                "requestId": "req-502",
                                "timestamp": 100.212,
                                "encodedDataLength": 248
                            }
                        }),
                    );
                    send_ws_json(
                        &mut stream,
                        &json!({
                            "method": "Network.requestWillBeSent",
                            "params": {
                                "requestId": "req-fail",
                                "timestamp": 100.300,
                                "request": {
                                    "method": "POST",
                                    "url": "http://localhost:3000/api/telemetry",
                                    "headers": {}
                                }
                            }
                        }),
                    );
                    send_ws_json(
                        &mut stream,
                        &json!({
                            "method": "Network.loadingFailed",
                            "params": {
                                "requestId": "req-fail",
                                "timestamp": 100.345,
                                "errorText": "net::ERR_CONNECTION_REFUSED"
                            }
                        }),
                    );
                    send_ws_json(
                        &mut stream,
                        &json!({
                            "method": "Runtime.exceptionThrown",
                            "params": {
                                "timestamp": 1732761731209.0,
                                "exceptionDetails": {
                                    "text": "Uncaught",
                                    "url": "http://localhost:3000/orders.js",
                                    "lineNumber": 87,
                                    "columnNumber": 4,
                                    "exception": {
                                        "description": "Error: HTTP 502 from /api/orders/99"
                                    }
                                }
                            }
                        }),
                    );
                }
            }
            "Accessibility.enable" => {
                send_ws_json(&mut stream, &json!({ "id": id, "result": {} }));
            }
            "Accessibility.getFullAXTree" => {
                if mode == MockMode::DomFallback {
                    send_ws_json(
                        &mut stream,
                        &json!({
                            "id": id,
                            "error": { "code": -32601, "message": "Accessibility domain not supported" }
                        }),
                    );
                    continue;
                }
                let resp = json!({
                    "id": id,
                    "result": {
                        "nodes": [
                            { "nodeId": "1", "role": { "value": "RootWebArea" }, "childIds": ["2", "wrapper"] },
                            { "nodeId": "2", "role": { "value": "navigation" }, "name": { "value": "Main" }, "childIds": ["3"] },
                            {
                                "nodeId": "3",
                                "role": { "value": "link" },
                                "name": { "value": "Orders" },
                                "properties": [{ "name": "current", "value": { "value": "page" } }],
                                "childIds": ["3t"]
                            },
                            { "nodeId": "3t", "role": { "value": "StaticText" }, "name": { "value": "Orders" } },
                            { "nodeId": "wrapper", "ignored": true, "role": { "value": "generic" }, "childIds": ["4", "5", "6", "7"] },
                            {
                                "nodeId": "4",
                                "role": { "value": "textbox" },
                                "name": { "value": "Search orders" },
                                "value": { "value": "ORD-99" },
                                "properties": [{ "name": "focused", "value": { "value": true } }]
                            },
                            {
                                "nodeId": "5",
                                "role": { "value": "textbox" },
                                "name": { "value": "Admin Password" },
                                "value": { "value": "TopSecretPass!99" },
                                "properties": [{ "name": "protected", "value": { "value": true } }]
                            },
                            {
                                "nodeId": "6",
                                "role": { "value": "button" },
                                "name": { "value": "Export CSV" },
                                "properties": [{ "name": "disabled", "value": { "value": true } }]
                            },
                            {
                                "nodeId": "7",
                                "role": { "value": "alert" },
                                "name": { "value": "Failed to load order #99 (502)" }
                            }
                        ]
                    }
                });
                if mode == MockMode::FragmentedWithPing {
                    let text = resp.to_string();
                    let bytes = text.as_bytes();
                    let split = bytes.len() / 2;
                    // Fragment 1 (FIN=0, opcode=Text)
                    let _ = write_server_ws_frame(&mut stream, false, 0x1, &bytes[..split]);
                    // Interleaved Ping control frame!
                    let _ = write_server_ws_frame(&mut stream, true, 0x9, b"ping-check");
                    // Fragment 2 (FIN=1, opcode=Continuation)
                    let _ = write_server_ws_frame(&mut stream, true, 0x0, &bytes[split..]);
                } else {
                    send_ws_json(&mut stream, &resp);
                }
            }
            "DOM.getDocument" => {
                send_ws_json(
                    &mut stream,
                    &json!({
                        "id": id,
                        "result": {
                            "root": {
                                "nodeType": 9,
                                "children": [
                                    {
                                        "nodeType": 1,
                                        "localName": "body",
                                        "children": [
                                            {
                                                "nodeType": 1,
                                                "localName": "h1",
                                                "children": [{ "nodeType": 3, "nodeValue": "DOM Fallback Orders" }]
                                            },
                                            {
                                                "nodeType": 1,
                                                "localName": "input",
                                                "attributes": ["type", "password", "aria-label", "Secret Pin", "value", "987654", "autofocus", ""]
                                            },
                                            {
                                                "nodeType": 1,
                                                "localName": "button",
                                                "attributes": ["disabled", ""],
                                                "children": [{ "nodeType": 3, "nodeValue": "Save" }]
                                            },
                                            {
                                                "nodeType": 1,
                                                "localName": "div",
                                                "attributes": ["role", "alert"],
                                                "children": [{ "nodeType": 3, "nodeValue": "Backend offline" }]
                                            }
                                        ]
                                    }
                                ]
                            }
                        }
                    }),
                );
            }
            "Network.getResponseBody" => {
                let body = format!(
                    "{{\"error\":\"bad gateway\",\"api_key\":\"sk-livebodysecret1234567890\",\"pad\":\"{}\"}}",
                    "a".repeat(700)
                );
                send_ws_json(
                    &mut stream,
                    &json!({
                        "id": id,
                        "result": {
                            "body": body,
                            "base64Encoded": false
                        }
                    }),
                );
            }
            "Network.getCookies" => {
                send_ws_json(
                    &mut stream,
                    &json!({
                        "id": id,
                        "result": {
                            "cookies": [
                                {
                                    "name": "session_id",
                                    "value": "s3ss10n-v4lu3-raw",
                                    "domain": "localhost",
                                    "path": "/",
                                    "httpOnly": true,
                                    "secure": false,
                                    "sameSite": "Lax"
                                },
                                {
                                    "name": "locale",
                                    "value": "en-US",
                                    "domain": "localhost",
                                    "path": "/",
                                    "httpOnly": false,
                                    "secure": false
                                }
                            ]
                        }
                    }),
                );
            }
            "IndexedDB.requestDatabaseNames" => {
                send_ws_json(
                    &mut stream,
                    &json!({
                        "id": id,
                        "result": {
                            "databaseNames": ["acme-cache"]
                        }
                    }),
                );
            }
            "IndexedDB.requestDatabase" => {
                send_ws_json(
                    &mut stream,
                    &json!({
                        "id": id,
                        "result": {
                            "databaseWithObjectStores": {
                                "name": "acme-cache",
                                "version": 1,
                                "objectStores": [
                                    { "name": "orders", "count": 128 },
                                    { "name": "products", "count": 42 }
                                ]
                            }
                        }
                    }),
                );
            }
            "CacheStorage.requestCacheNames" => {
                send_ws_json(
                    &mut stream,
                    &json!({
                        "id": id,
                        "result": {
                            "caches": [
                                {
                                    "cacheId": "http://localhost:3000|static-v1",
                                    "cacheName": "static-v1",
                                    "securityOrigin": "http://localhost:3000"
                                }
                            ]
                        }
                    }),
                );
            }
            "CacheStorage.requestEntries" => {
                send_ws_json(
                    &mut stream,
                    &json!({
                        "id": id,
                        "result": {
                            "cacheDataEntries": [],
                            "returnCount": 14
                        }
                    }),
                );
            }
            "Runtime.evaluate" => {
                let expr = params
                    .get("expression")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let value = if expr.contains("innerWidth") {
                    let page_url = if mode == MockMode::UserinfoInPageUrl {
                        "http://admin:SuperSecretPass!99@localhost:3000/orders"
                    } else {
                        "http://localhost:3000/orders?api_key=sk-supersecretkey1234567890"
                    };
                    json!({
                        "url": page_url,
                        "title": "Orders — Acme",
                        "width": 1440,
                        "height": 900
                    })
                    .to_string()
                } else if expr.contains("performance.getEntriesByType") {
                    json!([
                        {
                            "name": "http://localhost:3000/api/orders?q=ORD-99",
                            "duration": 34.4,
                            "transferSize": 4300,
                            "encodedBodySize": 4100,
                            "responseStatus": 200
                        }
                    ])
                    .to_string()
                } else if expr.contains("localStorage") {
                    json!({
                        "local": [
                            ["theme", "dark"],
                            ["auth_token", "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.sig123456789"]
                        ],
                        "session": [
                            ["draft_search", "ORD-99"]
                        ]
                    })
                    .to_string()
                } else {
                    "[]".to_string()
                };
                send_ws_json(
                    &mut stream,
                    &json!({
                        "id": id,
                        "result": {
                            "result": { "type": "string", "value": value }
                        }
                    }),
                );
            }
            _ => {
                send_ws_json(&mut stream, &json!({ "id": id, "result": {} }));
            }
        }
    }
}

fn send_ws_json(stream: &mut TcpStream, val: &Value) {
    let text = val.to_string();
    let _ = write_server_ws_frame(stream, true, 0x1, text.as_bytes());
}

fn write_server_ws_frame(
    stream: &mut TcpStream,
    fin: bool,
    opcode: u8,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut frame = Vec::with_capacity(10 + payload.len());
    frame.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0F));
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    stream.write_all(&frame)
}

fn read_client_ws_frame(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr).ok()?;
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = hdr[1] & 0x7F;
    let payload_len = match len_code {
        0..=125 => len_code as usize,
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).ok()?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).ok()?;
            u64::from_be_bytes(ext) as usize
        }
        _ => return None,
    };
    let mask = if masked {
        let mut key = [0u8; 4];
        stream.read_exact(&mut key).ok()?;
        Some(key)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        stream.read_exact(&mut payload).ok()?;
    }
    if let Some(key) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i & 3];
        }
    }
    Some((opcode, payload))
}

// ---------------------------------------------------------------------------
// Integration tests
// ---------------------------------------------------------------------------

#[test]
fn discovery_lists_targets_fetches_version_and_filters_adr006() {
    let server = MockCdpServer::start(MockMode::Full);

    let targets = discover_cdp_targets(&[server.port], 500);
    assert_eq!(
        targets.len(),
        1,
        "expected only normal page target, got {targets:?}"
    );
    assert_eq!(targets[0].kind, TargetKind::Cdp);
    assert_eq!(targets[0].title, "Orders — Acme");
    assert_eq!(targets[0].cdp_endpoint, Some(server.ws_endpoint()));

    let version = fetch_cdp_version(&server.http_endpoint(), 500, false).expect("fetch version");
    assert_eq!(version.browser, "MockChrome/132.0");
    assert_eq!(version.protocol_version, "1.3");
}

#[test]
fn discovery_falls_back_to_json_version_when_list_is_empty() {
    let server = MockCdpServer::start(MockMode::VersionFallbackOnly);
    let targets = discover_cdp_targets(&[server.port], 500);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].title, "MockChrome/132.0");
    assert!(
        targets[0]
            .cdp_endpoint
            .as_deref()
            .is_some_and(|u| u.contains("/devtools/browser/B1"))
    );
}

#[test]
fn full_capture_all_four_sections_and_redaction_via_run_collectors() {
    let server = MockCdpServer::start(MockMode::Full);
    let collector = CdpCollector::new(server.http_endpoint());

    let opts = CaptureOptions {
        sections: SectionMask::all(),
        watch_ms: 80,
        budget_chars: Some(12_000),
        redact: true,
        include_bodies: true,
        timeout_ms: 2_000,
        ..CaptureOptions::default()
    };

    let mut snap = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    run_collectors(&[&collector], &opts, &mut snap).expect("run_collectors should succeed");

    // TargetMeta
    assert_eq!(snap.target.kind, TargetKind::Cdp);
    assert_eq!(snap.target.title.as_deref(), Some("Orders — Acme"));
    assert_eq!(snap.target.viewport, Some((1440, 900)));
    assert!(snap.target.focus_ref.is_some());
    assert!(
        snap.target
            .url
            .as_deref()
            .is_some_and(|u| u.contains("<REDACTED:api_key>") && !u.contains("sk-supersecretkey"))
    );

    // [ui]
    assert!(
        snap.ui
            .nodes
            .iter()
            .any(|n| n.role == "nav" && n.name == "Main")
    );
    assert!(snap.ui.nodes.iter().any(|n| n.role == "link"
        && n.name == "Orders"
        && n.states.contains(&"current".to_string())));
    let search = snap
        .ui
        .nodes
        .iter()
        .find(|n| n.name == "Search orders")
        .expect("search input");
    assert_eq!(search.value.as_deref(), Some("ORD-99"));
    assert_eq!(snap.target.focus_ref.as_deref(), Some(search.id.as_str()));

    let pwd = snap
        .ui
        .nodes
        .iter()
        .find(|n| n.name == "Admin Password")
        .expect("password input");
    assert_eq!(pwd.value.as_deref(), Some("<REDACTED>"));

    assert!(snap.ui.nodes.iter().any(|n| n.role == "alert"));

    // [logs]
    assert!(snap.logs.entries.len() >= 3);
    assert!(
        snap.logs
            .entries
            .iter()
            .any(|e| e.source == "console" && e.level == LogLevel::Error)
    );
    assert!(
        snap.logs
            .entries
            .iter()
            .any(|e| e.source == "network" && e.level == LogLevel::Warn)
    );
    assert!(
        snap.logs
            .entries
            .iter()
            .any(|e| e.source == "pageerror" && e.level == LogLevel::Error)
    );

    // [network]
    let req_502 = snap
        .network
        .requests
        .iter()
        .find(|r| r.status == Some(502))
        .expect("live 502 request");
    assert!(req_502.failed);
    assert_eq!(req_502.error.as_deref(), Some("Bad Gateway"));
    assert_eq!(req_502.bytes, Some(248));
    assert_eq!(req_502.duration_ms, Some(112));
    assert!(
        req_502
            .headers
            .get("Authorization")
            .is_some_and(|v| v.starts_with("<REDACTED"))
    );
    let body = req_502.body_preview.as_deref().expect("truncated body");
    assert!(body.ends_with('…'), "expected truncated body preview");
    assert!(body.contains("<REDACTED:api_key>"));

    assert!(
        snap.network
            .requests
            .iter()
            .any(|r| r.failed && r.error.as_deref() == Some("net::ERR_CONNECTION_REFUSED"))
    );
    assert!(
        snap.network
            .requests
            .iter()
            .any(|r| r.url.contains("/api/orders?q=ORD-99") && r.status == Some(200))
    );

    // [storage]
    assert!(
        snap.storage
            .items
            .iter()
            .any(|i| i.kind == StorageKind::LocalStorage && i.key == "theme" && i.value == "dark")
    );
    assert!(snap.storage.items.iter().any(|i| {
        i.kind == StorageKind::LocalStorage && i.key == "auth_token" && i.value == "<REDACTED:jwt>"
    }));
    assert!(snap.storage.items.iter().any(|i| {
        i.kind == StorageKind::SessionStorage && i.key == "draft_search" && i.value == "ORD-99"
    }));
    let session_cookie = snap
        .storage
        .items
        .iter()
        .find(|i| i.kind == StorageKind::Cookie && i.key == "session_id")
        .expect("session_id cookie");
    assert_eq!(session_cookie.value, "<REDACTED>");
    assert!(session_cookie.flags.contains(&"HttpOnly".to_string()));
    assert!(session_cookie.flags.contains(&"SameSite=Lax".to_string()));
    assert!(
        session_cookie
            .flags
            .contains(&"domain=localhost".to_string())
    );

    let idb = snap
        .storage
        .items
        .iter()
        .find(|i| i.kind == StorageKind::IndexedDb && i.key == "acme-cache")
        .expect("IndexedDB item");
    assert_eq!(idb.value, "orders(128), products(42)");

    let cache = snap
        .storage
        .items
        .iter()
        .find(|i| i.kind == StorageKind::CacheStorage && i.key == "static-v1")
        .expect("CacheStorage item");
    assert_eq!(cache.value, "14 entries");

    // Verify rendered text and JSON contain zero leaked raw secrets
    let text = render_text(&snap, &RenderOptions::default());
    let json_out = render_json(&snap, false).expect("render_json");
    for secret in [
        "TopSecretPass!99",
        "s3ss10n-v4lu3-raw",
        "eyJhbGciOiJIUzI1NiJ9",
        "mysecrettokenvalue12345",
        "sk-supersecretkey1234567890",
        "sk-livebodysecret1234567890",
        "supersecretqueryval",
        "rawcookievalue123",
    ] {
        assert!(
            !text.contains(secret),
            "leaked secret `{secret}` in text:\n{text}"
        );
        assert!(
            !json_out.contains(secret),
            "leaked secret `{secret}` in JSON"
        );
    }
    assert!(text.contains("[ui]"));
    assert!(text.contains("[logs]"));
    assert!(text.contains("[network]"));
    assert!(text.contains("[storage]"));
}

#[test]
fn ui_falls_back_to_dom_when_ax_tree_is_unsupported() {
    let server = MockCdpServer::start(MockMode::DomFallback);
    let collector = CdpCollector::new(server.ws_endpoint());

    let opts = CaptureOptions {
        sections: SectionMask {
            ui: true,
            logs: false,
            network: false,
            storage: false,
            metrics: false,
        },
        timeout_ms: 2_000,
        ..CaptureOptions::default()
    };

    let mut snap = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    run_collectors(&[&collector], &opts, &mut snap).expect("DOM fallback capture should succeed");

    assert!(
        snap.ui
            .nodes
            .iter()
            .any(|n| n.role == "heading" && n.name == "DOM Fallback Orders")
    );
    let pin = snap
        .ui
        .nodes
        .iter()
        .find(|n| n.name == "Secret Pin")
        .expect("password input in DOM fallback");
    assert_eq!(pin.value.as_deref(), Some("<REDACTED>"));
    assert_eq!(snap.target.focus_ref.as_deref(), Some(pin.id.as_str()));
    assert!(
        snap.ui
            .nodes
            .iter()
            .any(|n| n.role == "alert" && n.name == "Backend offline")
    );
    // Disabled sections stay empty
    assert!(snap.logs.entries.is_empty());
    assert!(snap.network.requests.is_empty());
    assert!(snap.storage.items.is_empty());
}

#[test]
fn websocket_handles_fragmented_frames_and_interleaved_ping_pong() {
    let server = MockCdpServer::start(MockMode::FragmentedWithPing);
    let collector = CdpCollector::new(server.ws_endpoint());

    let opts = CaptureOptions {
        sections: SectionMask {
            ui: true,
            logs: false,
            network: false,
            storage: false,
            metrics: false,
        },
        timeout_ms: 2_000,
        ..CaptureOptions::default()
    };

    let mut snap = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    collector
        .collect(&opts, &mut snap)
        .expect("fragmented + ping response should succeed");
    assert!(!snap.ui.nodes.is_empty());
    // Give server thread a brief moment to record the Pong we sent back.
    for _ in 0..20 {
        if server.pong_count.load(Ordering::Relaxed) >= 1 {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        server.pong_count.load(Ordering::Relaxed) >= 1,
        "client must reply with Pong to server Ping"
    );
}

#[test]
fn loopback_guard_refuses_remote_endpoint_and_spoofed_ws_url() {
    let remote = CdpCollector::new("http://192.0.2.10:9222");
    let opts = CaptureOptions {
        timeout_ms: 500,
        ..CaptureOptions::default()
    };
    let mut snap = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    let err = remote
        .collect(&opts, &mut snap)
        .expect_err("non-loopback endpoint must be refused by default");
    assert!(matches!(err, CollectorError::Connection(_)), "got {err:?}");
    assert!(err.to_string().contains("non-loopback"));

    // Spoofed /json/list on 127.0.0.1 returning a non-loopback webSocketDebuggerUrl
    let spoof = MockCdpServer::start(MockMode::SpoofedRemoteWs);
    let err = list_cdp_targets(&spoof.http_endpoint(), 500, false)
        .expect_err("spoofed non-loopback webSocketDebuggerUrl must be refused");
    assert!(matches!(err, CollectorError::Connection(_)), "got {err:?}");

    // Explicit opt-in allows parsing the spoofed list without loopback refusal
    let allowed = list_cdp_targets(&spoof.http_endpoint(), 500, true)
        .expect("allow_remote=true permits remote debugger URL");
    assert_eq!(allowed.len(), 1);

    // Direct endpoint check
    let ep = CdpEndpoint::parse("ws://example.com:9222/devtools/page/1").unwrap();
    assert!(ep.ensure_loopback(false).is_err());
    assert!(ep.ensure_loopback(true).is_ok());
}

#[test]
fn timeouts_are_enforced_for_http_discovery_and_cdp_rpc() {
    let stall_http = MockCdpServer::start(MockMode::StallHttp);
    let start = Instant::now();
    let err = list_cdp_targets(&stall_http.http_endpoint(), 120, false)
        .expect_err("stalled HTTP server must time out");
    assert!(
        matches!(err, CollectorError::Timeout { .. }),
        "expected Timeout, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "timeout took too long: {:?}",
        start.elapsed()
    );

    let stall_rpc = MockCdpServer::start(MockMode::StallRpc);
    let collector = CdpCollector::new(stall_rpc.ws_endpoint());
    let opts = CaptureOptions {
        sections: SectionMask {
            ui: true,
            logs: false,
            network: false,
            storage: false,
            metrics: false,
        },
        timeout_ms: 150,
        ..CaptureOptions::default()
    };
    let mut snap = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    let start = Instant::now();
    let err = collector
        .collect(&opts, &mut snap)
        .expect_err("stalled CDP RPC must time out");
    assert!(
        matches!(err, CollectorError::Timeout { .. }),
        "expected Timeout, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "RPC timeout took too long: {:?}",
        start.elapsed()
    );
}

#[test]
fn max_frame_bytes_rejects_oversized_http_and_ws_payloads() {
    let big_http = MockCdpServer::start(MockMode::OversizedHttpBody);
    let collector_http = CdpCollector::new(big_http.http_endpoint()).with_max_frame_bytes(4_096);
    let opts = CaptureOptions {
        timeout_ms: 1_000,
        ..CaptureOptions::default()
    };
    let mut snap = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    let err = collector_http
        .collect(&opts, &mut snap)
        .expect_err("oversized HTTP discovery body must be rejected");
    assert!(matches!(err, CollectorError::Protocol(_)), "got {err:?}");

    let big_ws = MockCdpServer::start(MockMode::OversizedWsFrame);
    let collector_ws = CdpCollector::new(big_ws.ws_endpoint()).with_max_frame_bytes(4_096);
    let opts_ui = CaptureOptions {
        sections: SectionMask {
            ui: true,
            logs: false,
            network: false,
            storage: false,
            metrics: false,
        },
        timeout_ms: 1_000,
        ..CaptureOptions::default()
    };
    let mut snap2 = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    let err = collector_ws
        .collect(&opts_ui, &mut snap2)
        .expect_err("oversized WS frame must be rejected");
    assert!(matches!(err, CollectorError::Protocol(_)), "got {err:?}");
}

#[test]
fn storage_scope_strips_userinfo_from_page_url() {
    let server = MockCdpServer::start(MockMode::UserinfoInPageUrl);
    let collector = CdpCollector::new(server.ws_endpoint());
    let opts = CaptureOptions {
        sections: SectionMask {
            ui: false,
            logs: false,
            network: false,
            storage: true,
            metrics: false,
        },
        timeout_ms: 2_000,
        ..CaptureOptions::default()
    };

    let mut snap = Snapshot::new(TargetMeta::default(), "2026-11-28T02:45:00Z");
    collector
        .collect(&opts, &mut snap)
        .expect("storage capture with userinfo URL should succeed");

    assert!(!snap.storage.items.is_empty());
    for item in &snap.storage.items {
        if let Some(scope) = item.scope.as_deref() {
            assert_eq!(scope, "http://localhost:3000");
            assert!(!scope.contains("admin"));
            assert!(!scope.contains("SuperSecretPass"));
        }
    }
}

#[test]
fn cdp_log_stream_polls_initial_and_live_console_events_without_reconnecting() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock ws");
    let addr = listener.local_addr().unwrap();

    let server_handle = thread::spawn(move || {
        // 1. Discovery request (`/json/list`)
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            if let Some((req_line, _)) = read_http_request(&mut stream)
                && req_line.starts_with("GET /json/list ")
            {
                let body = serde_json::to_string(&json!([{
                    "id": "PAGE-STREAM",
                    "type": "page",
                    "title": "Stream Tab",
                    "url": "http://localhost:3000/stream",
                    "webSocketDebuggerUrl": format!("ws://127.0.0.1:{}/devtools/page/PAGE-STREAM", addr.port())
                }]))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        }

        // 2. WebSocket session
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let (_, headers) = read_http_request(&mut stream).unwrap_or_default();
            let key = headers
                .iter()
                .find_map(|(k, v)| {
                    if k.eq_ignore_ascii_case("sec-websocket-key") {
                        Some(v.clone())
                    } else {
                        None
                    }
                })
                .unwrap_or_default();
            let accept = compute_accept_key(&key);
            let upgrade = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let _ = stream.write_all(upgrade.as_bytes());
            let _ = stream.flush();

            // Expect Runtime.enable and Log.enable
            for _ in 0..2 {
                if let Some((_op, payload)) = read_client_ws_frame(&mut stream) {
                    let parsed: Value = serde_json::from_slice(&payload).unwrap();
                    let id = parsed["id"].as_u64().unwrap();
                    let method = parsed["method"].as_str().unwrap_or("");
                    send_ws_json(&mut stream, &json!({ "id": id, "result": {} }));
                    if method == "Runtime.enable" {
                        send_ws_json(
                            &mut stream,
                            &json!({
                                "method": "Runtime.consoleAPICalled",
                                "params": {
                                    "type": "log",
                                    "timestamp": 1_732_761_731_000.0,
                                    "args": [{ "type": "string", "value": "initial boot log" }]
                                }
                            }),
                        );
                    }
                }
            }

            // Wait briefly, then push a second live event without reconnecting.
            thread::sleep(Duration::from_millis(90));
            send_ws_json(
                &mut stream,
                &json!({
                    "method": "Runtime.exceptionThrown",
                    "params": {
                        "timestamp": 1_732_761_732_000.0,
                        "exceptionDetails": {
                            "text": "Uncaught",
                            "exception": { "description": "Error: live stream boom" }
                        }
                    }
                }),
            );
            thread::sleep(Duration::from_millis(80));
            let _ = write_server_ws_frame(&mut stream, true, 0x8, &[]);
        }
    });

    let cfg = CdpCollectorConfig::new(format!("http://127.0.0.1:{}", addr.port()));
    let mut stream = CdpLogStream::connect(&cfg, 2_000).expect("connect stream");
    assert!(stream.stream_key().contains("PAGE-STREAM"));

    let first = stream.poll(Duration::from_millis(40)).expect("first poll");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].message, "initial boot log");

    let mut collected = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && collected.is_empty() {
        let batch = stream.poll(Duration::from_millis(60)).expect("follow poll");
        collected.extend(batch);
    }
    assert_eq!(collected.len(), 1, "expected live exception: {collected:?}");
    assert_eq!(collected[0].level, LogLevel::Error);
    assert!(collected[0].message.contains("live stream boom"));

    stream.close();
    let _ = server_handle.join();
}
