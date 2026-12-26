# appsnap

[English](README.md) | 繁體中文

把執行中應用程式的完整狀態（**UI 樹、日誌、網路、儲存、效能指標**）擷取成一個精簡、已遮蔽機密、可比對差異的文字檔，供 AI agent 讀取。獨立的 Rust CLI 與 stdio MCP 伺服器，支援 Windows 與本機回送（loopback）CDP 目標。

## 架構

| Crate | 用途 |
| :--- | :--- |
| `crates/appsnap-core` | 共用的 `Snapshot` IR、`Collector` trait、指標趨勢偵測、ADR-006 拒絕清單、預設開啟的機密遮蔽、依字元預算輸出的 `.appsnap.txt` 渲染器、結構化差異引擎，以及 `~/.appsnap` 儲存與清理（GC）。 |
| `crates/appsnap-cdp` | 純 Rust 的本機 Chrome DevTools Protocol 用戶端（HTTP `/json/list` 與 `/json/version` 探索 + RFC 6455 WebSocket + JSON-RPC 2.0），收集 AX/DOM UI、console/pageerror 日誌、資源計時與即時網路事件，以及瀏覽器儲存（`localStorage`、`sessionStorage`、cookies、IndexedDB、Cache Storage）。 |
| `crates/appsnap-native` | 僅背景、唯讀的 Windows 收集器：頂層視窗與程序探索、`--remote-debugging-port` 偵測、COM UI Automation 樹、IP Helper TCP/UDP socket、程序樹指標（CPU、記憶體、handle、執行緒、socket）、唯讀日誌檔追蹤 + `appsnap run` stdout/stderr 分流，以及唯讀儲存與 SQLite-WAL 檢查。 |
| `crates/appsnap-mcp` | Stdio JSON-RPC 2.0 MCP 伺服器（`appsnap_targets`、`appsnap_see`、`appsnap_capture`、`appsnap_diff`、`appsnap_logs`），支援 NDJSON 與 `Content-Length` 分框。 |
| `crates/appsnap` | `clap` CLI 執行檔（`appsnap`）與共用的混合目標路由（`cdp`、`native`、`cdp+native`，以及僅日誌或儲存的擷取）。 |

## 建置與測試

需要 Rust 1.85 以上（edition 2024）。

```powershell
cargo build --release
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## 指令

全域選項：`--store <DIR>`（或環境變數 `APPSNAP_HOME`）可覆寫預設的 `~/.appsnap` 儲存目錄。

```powershell
# 列出可探索的 CDP 目標與可見的桌面視窗
appsnap targets [--cdp <port>...] [--timeout <ms>] [--json]

# 擷取目標並輸出依預算精簡的 .appsnap.txt（預設 12,000 字元）
appsnap see [target] [--cdp <endpoint>] [--allow-remote-cdp] [--pid <pid>]
            [--log <path>...] [--storage-dir <path>...]
            [--sections ui,logs,network,storage,metrics] [--watch <ms>] [--timeout <ms>]
            [--budget <chars>] [--full] [--diff] [--save] [--out <path>]
            [--json] [--bodies] [--no-redact]

# 擷取並將 .json + .txt 存入 ~/.appsnap/snapshots/（可另加 --out）
appsnap capture [與 see 相同的旗標] [--out <path>]

# 比對兩份已儲存的快照（快照 ID 或 .json/.txt 檔案路徑）
appsnap diff <old> <new> [--sections ...] [--budget <chars>] [--full] [--json]

# 啟動指令，將 stdout/stderr 分流到 [logs]，並在 --watch 到期或結束時擷取快照（或用 --follow 持續輸出日誌）
appsnap run [--out <path>] [--watch <ms>] [--cdp <endpoint>] [--log <path>...]
            [--storage-dir <path>...] [--sections ...] [--budget <chars>]
            [--full] [--save] [--json] [--quiet] [--follow] -- <cmd> [args...]

# 持續輸出新日誌（--follow），或只回傳上次呼叫後新增的行（--since-last）
appsnap logs [target] [--cdp <endpoint>] [--allow-remote-cdp] [--pid <pid>]
             [--log <path>...] [--follow] [--since-last] [--agent <id>]
             [--watch <ms>] [--poll-ms <ms>] [--timeout <ms>]
             [--budget <chars>] [--full] [--json] [--no-redact] [-- <cmd> [args...]]

# 取樣程序樹指標，或持續追蹤並只輸出有意義的變化
appsnap metrics [target] [--pid <pid>] [--watch <ms>] [--follow]
                [--interval <ms>] [--duration <ms>] [--window <ms>]
                [--mem-pct <pct>] [--cpu-pct <pct>] [--json]

# 檢視或清理本機快照歷史
appsnap history [n] [--json]
appsnap gc [--days 7] [--max-mb 200] [--json]

# 啟動 stdio MCP 伺服器
appsnap mcp
```

### 目標路由

- **明確指定 CDP：** `--cdp 9222`、`--cdp 127.0.0.1:9222`、`--cdp http://127.0.0.1:9222`、`--cdp ws://...`、`cdp:<port|url|query>`，或直接以 `http://`/`ws://` 目標作為參數。
- **原生桌面 / 程序：** 視窗標題子字串、執行檔名稱、`native:pid-<N>` 或 `--pid <pid>`。
- **自動混合（`cdp+native`）：** 若解析到的原生程序（或 `--pid`）的命令列含有 `--remote-debugging-port=<N>`，`appsnap` 會自動執行 `CdpCollector` 收集網頁 UI、日誌、網路與儲存，並同時執行 `NativeCollector`（略過 UIA）收集 PID、記憶體、作業系統 TCP/UDP socket，以及本機日誌與儲存路徑。也可以明確同時指定 `--cdp` 與 `--pid`。
- **僅日誌 / 儲存：** 不指定執行中的目標，只傳入 `--log <path>` 和/或 `--storage-dir <path>`，即可唯讀檢查檔案與 SQLite 資料庫。

### 日誌追蹤與增量游標

- **`appsnap logs --follow`**（以及 **`appsnap run --follow`**）會即時輸出新的、已遮蔽敏感資料的 `[logs]` 行，來源可以是 CDP（`Runtime` / `Log`）、`--log <path>` 檔案，或 `-- <cmd>` 的 stdout/stderr，並在 `--budget` 內優先保留錯誤與警告。加上 `--json` 可輸出 NDJSON 格式的 `LogEntry`。
- **`appsnap logs --since-last`** 只回傳此代理程式上次呼叫後新增的行；沒有新內容時回傳 `unchanged`。每個代理程式的游標存放在 `~/.appsnap/cursors/<agent>.json`（以 `--agent <id>` 或 `APPSNAP_AGENT` 指定，預設為 `default`），檔案被截斷或輪替時會重設，並輸出一行 `warn:`。

### 指標

`[metrics]` 涵蓋目標的整個程序樹：CPU、記憶體、handle、執行緒與開啟中的 socket。搭配 `--watch <ms>` 時，會顯示目前值以及該時段內的最小值與最大值。

`appsnap metrics --follow` 先輸出一行基準值，之後只輸出以下變化：`memory rising`、`cpu pinned`、`cpu recovered`、`handles rising`、`threads rising`、`sockets rising`。

| 旗標 | 預設 | 說明 |
| :--- | :--- | :--- |
| `--watch <ms>` | `0` | 計算最小值與最大值的取樣時段（非 follow 模式）。 |
| `--follow` | 關 | 持續取樣，直到目標結束、達到 `--duration` 或按下 Ctrl+C。 |
| `--interval <ms>` | `500` | 取樣間隔。 |
| `--duration <ms>` | `0` | follow 模式的時間上限；`0` 表示不限。 |
| `--window <ms>` | `10000` | 判斷上升趨勢的時間窗。 |
| `--mem-pct <pct>` | `30` | 記憶體在 `--window` 內上升超過此百分比時輸出 `memory rising`。 |
| `--cpu-pct <pct>` | `90` | CPU 持續高於此百分比時輸出 `cpu pinned`。 |
| `--json` | 關 | 輸出 JSON；搭配 `--follow` 時為 NDJSON（`baseline` / `alert` / `exited` 事件）。 |

```text
# appsnap metrics --follow | target: "worker.exe" | pid: 7316 | baseline: mem=34.1MB handles=355 threads=11 sockets=0
08:52:39.434 [metrics] memory rising: 34.1MB -> 50.0MB (+46% in 864ms)
08:52:48.936 [metrics] cpu pinned: 91.4% (3 samples / 576ms)
08:52:50.081 [metrics] cpu recovered: 0.0%
# target exited (pid 7316)
```

## `.appsnap.txt` 範例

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

輸出超過 `--budget`（預設 `12000` 字元）時，會依比例分配給各已啟用區段，並優先保留警示與聚焦中的 UI 控制項、`ERR`/`WRN` 日誌、失敗的 HTTP 請求、監聽中的 socket，以及儲存區標頭。

### 重複的日誌

`see`、`capture`、`diff` 與 `logs` 會把重複的日誌合併成一行，並附上次數與時間範圍：

```text
[logs] (3 shown from 342 lines, 341 errors, 0 warn)
ERR ×338 (12:01:01–12:06:40) [console] Failed to fetch /api/user/<num> (latest: "Failed to fetch /api/user/338")
ERR ×3 (12:02:10–12:05:32) [console] Connection reset
12:06:41 INF [stdout] Listening on port 3000
```

- 完全相同的行一律合併。
- 只有數字、ID、時間戳記或 IP 位址不同的行，至少有五種不同內容時才會合併。
- 等級、來源、文字、檔名、程式碼位置，或狀態碼與錯誤碼不同的行（例如 `GET /x 200` 與 `GET /x 500`）絕不合併。

`--full`、`--follow` 與 `--json` 會列出每一行。


## 安全、隱私與預設值

- **機密遮蔽（預設開啟）：** 遮蔽敏感鍵名（`token`、`secret`、`password`、`auth`、`session`、`cookie`、`jwt`、`api_key`、`bearer`、`credential`、`private_key` 等）、HTTP 標頭（`Authorization`、`Cookie`、`Set-Cookie`、`X-Api-Key`）、密碼輸入框，以及 token 值樣式（JWT、`Bearer`/`Basic` 憑證、`sk-`、`ghp_`、`github_pat_`、`AIza`、`AKIA`、`xox*-`）。傳入 `--no-redact` 會停用值的遮蔽，並在快照標頭加上 `[WARNING: redaction disabled]`。
- **ADR-006 拒絕清單（寫死，無法覆寫）：** 對 `sing-box.exe`、`singbox-watch.exe`、`proxy-tray.exe`，以及 `Tools\sing-box` 或 `Tools\singbox-watch` 底下的路徑，拒絕檢查、探索、socket 掃描、指標取樣、日誌與儲存讀取，以及 `appsnap run` 執行。
- **ADR-008 僅背景、唯讀的原生擷取：** 不呼叫 `SetForegroundWindow`、不改變視窗焦點、不注入輸入；程序只以 `PROCESS_QUERY_LIMITED_INFORMATION` 開啟；檔案與 SQLite 資料庫（含 `-wal` 疊加）一律唯讀開啟，不建立 `-shm`/`-wal` 附屬檔。
- **預設只允許本機 CDP：** 只允許 `127.0.0.1`、`::1` 與 `localhost`（DNS 解析後及 `/json/list` 的 `webSocketDebuggerUrl` 都會驗證），除非明確傳入 `--allow-remote-cdp`。
- **收集上限與清理：** 最多 2,000 個 UI 節點、500 筆日誌、500 筆網路請求或 socket、500 筆儲存項目，每個輸出欄位值最多 256 字元，每個收集器預設逾時 5 秒，HTTP/WS 訊框上限 8 MiB。`~/.appsnap/snapshots/` 中的本機快照在 7 天或 200 MiB 時自動清理（可用 `appsnap gc` 調整）。

## MCP 設定

在 MCP 用戶端設定中，把 `appsnap mcp` 加為 stdio MCP 伺服器：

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

提供的工具：
- `appsnap_targets` — 列出可探索的 CDP 與原生目標（已套用 ADR-006 過濾）。
- `appsnap_see` — 擷取並回傳依預算精簡的文字（或 JSON，或與最近一次已儲存快照的差異）。`sections` 可包含 `metrics`。
- `appsnap_capture` — 擷取、將 `.json` + `.txt` 存入本機儲存區，並回傳檔案路徑與一行摘要。
- `appsnap_diff` — 依 ID 或 `.json`/`.txt` 檔案路徑比對兩份已儲存的快照。
- `appsnap_logs` — 從 CDP、原生目標或 `--log` 路徑收集日誌，可用 `since_last` 與 `agent_id` 使用各代理程式自己的游標（沒有新行時回傳 `unchanged`）。
