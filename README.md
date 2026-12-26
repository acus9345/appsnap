# appsnap

English | [繁體中文](README_zh.md)

Capture a running app's whole state (**UI tree, logs, network, storage, metrics**) as one compact, redacted, diffable text file an AI agent can read. Standalone Rust CLI and stdio MCP server for Windows and loopback CDP targets.

## Architecture

| Crate | Purpose |
| :--- | :--- |
| `crates/appsnap-core` | Shared `Snapshot` IR, `Collector` trait, metrics trend detector, ADR-006 denylist, default-on secret redactor, char-budgeted `.appsnap.txt` renderer, structured diff engine, and `~/.appsnap` store/GC. |
| `crates/appsnap-cdp` | Pure-Rust loopback Chrome DevTools Protocol client (HTTP `/json/list` & `/json/version` discovery + RFC 6455 WebSocket + JSON-RPC 2.0) collecting AX/DOM UI, console/pageerror logs, resource timing + live network events, and browser storage (`localStorage`, `sessionStorage`, cookies, IndexedDB, Cache Storage). |
| `crates/appsnap-native` | Background-only, read-only Windows collectors: top-level window/process discovery, `--remote-debugging-port` detection, COM UI Automation tree, IP Helper TCP/UDP sockets, process-tree metrics (CPU, memory, handles, threads, sockets), read-only log file tailing + `appsnap run` stdout/stderr tee, and read-only storage/SQLite-WAL inspection. |
| `crates/appsnap-mcp` | Stdio JSON-RPC 2.0 MCP server (`appsnap_targets`, `appsnap_see`, `appsnap_capture`, `appsnap_diff`, `appsnap_logs`) supporting NDJSON and `Content-Length` framing. |
| `crates/appsnap` | `clap` CLI binary (`appsnap`) and shared hybrid target router (`cdp`, `native`, `cdp+native`, and log/storage-only captures). |

## Build & Test

Requires Rust 1.85+ (edition 2024).

```powershell
cargo build --release
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Commands

Global option: `--store <DIR>` (or `APPSNAP_HOME` env var) overrides the default `~/.appsnap` store directory.

```powershell
# List discoverable CDP targets and visible desktop windows
appsnap targets [--cdp <port>...] [--timeout <ms>] [--json]

# Capture a target and print compact budgeted .appsnap.txt (default 12,000 chars)
appsnap see [target] [--cdp <endpoint>] [--allow-remote-cdp] [--pid <pid>]
            [--log <path>...] [--storage-dir <path>...]
            [--sections ui,logs,network,storage,metrics] [--watch <ms>] [--timeout <ms>]
            [--budget <chars>] [--full] [--diff] [--save] [--out <path>]
            [--json] [--bodies] [--no-redact]

# Capture and persist .json + .txt into ~/.appsnap/snapshots/ (plus optional --out)
appsnap capture [same flags as see] [--out <path>]

# Compare two saved snapshots (by snapshot ID or .json/.txt file path)
appsnap diff <old> <new> [--sections ...] [--budget <chars>] [--full] [--json]

# Spawn a command, tee stdout/stderr into [logs], and snapshot on --watch/exit (or --follow logs)
appsnap run [--out <path>] [--watch <ms>] [--cdp <endpoint>] [--log <path>...]
            [--storage-dir <path>...] [--sections ...] [--budget <chars>]
            [--full] [--save] [--json] [--quiet] [--follow] -- <cmd> [args...]

# Stream new logs (--follow) or return only new lines since previous call (--since-last)
appsnap logs [target] [--cdp <endpoint>] [--allow-remote-cdp] [--pid <pid>]
             [--log <path>...] [--follow] [--since-last] [--agent <id>]
             [--watch <ms>] [--poll-ms <ms>] [--timeout <ms>]
             [--budget <chars>] [--full] [--json] [--no-redact] [-- <cmd> [args...]]

# Inspect or prune local snapshot history
appsnap history [n] [--json]
appsnap gc [--days 7] [--max-mb 200] [--json]

# Sample process-tree metrics, or follow and print only meaningful changes
appsnap metrics [target] [--pid <pid>] [--watch <ms>] [--follow]
                [--interval <ms>] [--duration <ms>] [--window <ms>]
                [--mem-pct <pct>] [--cpu-pct <pct>] [--json]

# Start the stdio MCP server
appsnap mcp
```

### Target Routing

- **Explicit CDP:** `--cdp 9222`, `--cdp 127.0.0.1:9222`, `--cdp http://127.0.0.1:9222`, `--cdp ws://...`, `cdp:<port|url|query>`, or a direct `http://`/`ws://` target argument.
- **Native desktop / process:** window title substring, executable name, `native:pid-<N>`, or `--pid <pid>`.
- **Automatic hybrid (`cdp+native`):** when a resolved native process (or `--pid`) exposes `--remote-debugging-port=<N>` in its command line, `appsnap` automatically runs `CdpCollector` for rich web UI/logs/network/storage alongside `NativeCollector` (with UIA skipped) for PID, memory, OS TCP/UDP sockets, and local log/storage paths. You can also combine `--cdp` and `--pid` explicitly.
- **Log / storage only:** pass `--log <path>` and/or `--storage-dir <path>` without a live target to inspect files and SQLite databases read-only.

### Logs Follow & Incremental Cursors

- **`appsnap logs --follow`** (and **`appsnap run --follow`**) streams new redacted `[logs]` lines as they arrive from CDP (`Runtime` / `Log`), `--log <path>` files, or `-- <cmd>` stdout/stderr, keeping error/warning priority within `--budget`. Pass `--json` for NDJSON `LogEntry` lines.
- **`appsnap logs --since-last`** returns only lines new since this agent's previous call, or `unchanged` when nothing new arrived. Per-agent cursors live under `~/.appsnap/cursors/<agent>.json` (set via `--agent <id>` or `APPSNAP_AGENT`, default `default`) and reset cleanly with a `warn:` line on file truncation or rotation.

### Metrics

`[metrics]` covers the target's process tree: CPU, memory, handles, threads, and open sockets. With `--watch <ms>`, it shows current values plus min/max over the window.

`appsnap metrics --follow` prints a baseline line, then only these changes: `memory rising`, `cpu pinned`, `cpu recovered`, `handles rising`, `threads rising`, `sockets rising`.

| Flag | Default | Meaning |
| :--- | :--- | :--- |
| `--watch <ms>` | `0` | Sampling window for min/max (non-follow mode). |
| `--follow` | off | Sample until the target exits, `--duration`, or Ctrl+C. |
| `--interval <ms>` | `500` | Time between samples. |
| `--duration <ms>` | `0` | Follow time limit; `0` means no limit. |
| `--window <ms>` | `10000` | Trend window for rise detection. |
| `--mem-pct <pct>` | `30` | Memory rise within `--window` that emits `memory rising`. |
| `--cpu-pct <pct>` | `90` | Sustained CPU that emits `cpu pinned`. |
| `--json` | off | JSON output; NDJSON (`baseline` / `alert` / `exited` events) with `--follow`. |

```text
# appsnap metrics --follow | target: "worker.exe" | pid: 7316 | baseline: mem=34.1MB handles=355 threads=11 sockets=0
08:52:39.434 [metrics] memory rising: 34.1MB -> 50.0MB (+46% in 864ms)
08:52:48.936 [metrics] cpu pinned: 91.4% (3 samples / 576ms)
08:52:50.081 [metrics] cpu recovered: 0.0%
# target exited (pid 7316)
```

## Sample `.appsnap.txt`

```text
# appsnap v1 | 2026-11-28T02:45:00Z | target: "Acme Dashboard" | kind: cdp+native | pid: 18420
meta: url=http://localhost:3000/orders viewport=1440x900 title="Orders — Acme" focus=e5 mem=142MB

[ui] (7 shown / 118 total)
e1 nav "Main"
  e2 link "Dashboard"
  e3 link "Orders" [current]
e4 heading "Orders"
e5 input "Search orders" = "ORD-99" [focused]
e6 button "Export CSV" [disabled]
e7 alert "Failed to load order #99 (502)"
... (+111 omitted; use --full or --section ui)

[logs] (4 shown, 2 errors, 1 warn)
14:02:11.204 ERR [console] TypeError: Cannot read properties of undefined
14:02:11.209 ERR [pageerror] Unhandled rejection: HTTP 502 from /api/orders/99
14:02:11.310 WRN [console] Retry 1/3 scheduled in 1000ms
14:02:12.400 INF [stdout] GET /api/orders/99 -> 502 (112ms)

[network] (4 shown, 1 failed, 2 sockets)
FAIL 502 GET  /api/orders/99 112ms 248B err="Bad Gateway"
200      GET  /api/orders?q=ORD-99 34ms 4.2KB
sock LISTEN      127.0.0.1:3000
sock ESTABLISHED 127.0.0.1:54112 -> 127.0.0.1:5432

[storage] (localStorage=2, sessionStorage=1, cookies=1, idb=1)
ls  theme = "dark"
ls  auth_token = <REDACTED:jwt>
ss  draft_search = "ORD-99"
ck  session_id = <REDACTED> (HttpOnly, SameSite=Lax, domain=localhost)
idb acme-cache: orders(128), products(42)

[metrics] (4 samples / 1.5s, procs=3)
cpu=2.1% (min 0.0%, max 6.3%) mem=142.0MB (min 141.2MB, max 142.4MB)
handles=553 (min 553, max 553) threads=15 (min 15, max 15) sockets=2 (min 2, max 2)
```

When rendered output exceeds `--budget` (default `12000` chars), space is allocated proportionally across enabled sections while prioritizing alerts/focused UI controls, `ERR`/`WRN` logs, failed HTTP requests, listening sockets, and storage headers.

### Repeated log lines

`see`, `capture`, `diff` and `logs` show repeated log lines as one line with a count and a time range:

```text
[logs] (3 shown from 342 lines, 341 errors, 0 warn)
ERR ×338 (12:01:01–12:06:40) [console] Failed to fetch /api/user/<num> (latest: "Failed to fetch /api/user/338")
ERR ×3 (12:02:10–12:05:32) [console] Connection reset
12:06:41 INF [stdout] Listening on port 3000
```

- Identical lines always share one line.
- Lines that differ only in numbers, IDs, timestamps or IP addresses share one when there are at least five different ones.
- Lines with different levels, sources, words, file names, code positions, or status and error codes (`GET /x 200` and `GET /x 500`) never do.

`--full`, `--follow` and `--json` list every line.


## Safety, Privacy & Defaults

- **Secret redaction (ON by default):** Redacts sensitive key names (`token`, `secret`, `password`, `auth`, `session`, `cookie`, `jwt`, `api_key`, `bearer`, `credential`, `private_key`, etc.), HTTP headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`), password UI inputs, and token value patterns (JWTs, `Bearer`/`Basic` credentials, `sk-`, `ghp_`, `github_pat_`, `AIza`, `AKIA`, `xox*-`). Passing `--no-redact` disables value redaction and stamps `[WARNING: redaction disabled]` in the snapshot header.
- **ADR-006 denylist (hard-coded, non-overridable):** Refuses inspection, discovery, socket scanning, metrics sampling, log/storage reading, and `appsnap run` execution for `sing-box.exe`, `singbox-watch.exe`, `proxy-tray.exe`, and paths under `Tools\sing-box` or `Tools\singbox-watch`.
- **ADR-008 background-only, read-only native capture:** Never calls `SetForegroundWindow`, never changes window focus, never injects input, opens processes with `PROCESS_QUERY_LIMITED_INFORMATION` only, and opens files and SQLite databases (including `-wal` overlays) strictly read-only without creating `-shm`/`-wal` sidecars.
- **Loopback-only CDP by default:** Only `127.0.0.1`, `::1`, and `localhost` (verified after DNS resolution and on `/json/list` `webSocketDebuggerUrl`) are permitted unless `--allow-remote-cdp` is explicitly passed.
- **Hard collector caps & GC:** Max 2,000 UI nodes, 500 log entries, 500 network requests/sockets, 500 storage items, 256-char rendered field values, 5s default per-collector timeout, and 8 MiB HTTP/WS frame cap. Local snapshots in `~/.appsnap/snapshots/` auto-prune at 7 days / 200 MiB (configurable via `appsnap gc`).

## MCP Setup

Add `appsnap mcp` as a stdio MCP server in your MCP client configuration:

```json
{
  "mcpServers": {
    "appsnap": {
      "command": "appsnap",
      "args": ["mcp"]
    }
  }
}
```

Exposed tools:
- `appsnap_targets` — list discoverable CDP and native targets (ADR-006 filtered).
- `appsnap_see` — capture and return compact budgeted text (or JSON / diff against the latest saved snapshot). `sections` accepts `metrics`.
- `appsnap_capture` — capture, persist `.json` + `.txt` into the local store, and return file paths + 1-line summary.
- `appsnap_diff` — diff two saved snapshots by ID or `.json`/`.txt` file path.
- `appsnap_logs` — collect logs from CDP, native targets, or `--log` paths with optional `since_last` and `agent_id` per-agent cursors (returns `unchanged` when no new lines arrived).
