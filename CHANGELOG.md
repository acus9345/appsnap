# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/).

## [0.4.0] - 2026-12-27

### Added

- Repeated log lines are shown as one line with a count and a time range in `see`, `capture`, `diff`, `logs` and the MCP tools. Lines that differ only in numbers, IDs, timestamps or IP addresses are included when there are at least five different ones. Lines with different status or error codes, file names or code positions stay apart. `--full`, `--follow` and `--json` still list every line.

### Changed

- Updated `serde` and `pin-project-lite`: the locked versions had been yanked from crates.io, so `cargo install --locked` printed warnings.
- A `.appsnap.txt` saved by 0.3.0 or older that has repeated log lines differs from a new one in how it lists them.

## [0.3.0] - 2026-12-25

### Added

- **`appsnap logs`**: `--follow` streams new log lines from CDP, `--log` files or a command's output; `--since-last` returns only the lines added since this agent's previous call, or `unchanged`. Each agent has its own cursor in `~/.appsnap/cursors/`, set with `--agent <id>` or `APPSNAP_AGENT`, which resets when a file is truncated or rotated. Lines are redacted by default.
- **`appsnap run --follow`**: streams the command's log lines while it runs.
- **`appsnap_logs`** MCP tool, with optional `since_last` and `agent_id`.

### Fixed

- Stopping a command started by `appsnap run` no longer hangs until processes the command started have exited too.

## [0.2.0] - 2026-12-21

### Added

- **`[metrics]` section**: CPU, memory, handle, thread, and open-socket counts for the target process tree, with min/max over the `--watch` window. Available in `see`, `capture`, `run`, `diff`, and the MCP `sections` argument.
- **`appsnap metrics`**: samples metrics; `--follow` prints only meaningful changes (`memory rising`, `cpu pinned`, `cpu recovered`, `handles rising`, `threads rising`, `sockets rising`). Flags: `--watch`, `--interval`, `--duration`, `--window`, `--mem-pct`, `--cpu-pct`, `--json` (NDJSON in follow mode). Read-only (ADR-008); ADR-006 denylist applies.

### Fixed

- `redact_url` no longer re-redacts a URL that already contains a redaction sentinel, so values redacted upstream keep their marker.

## [0.1.0] - 2026-11-28

### Added

- **`appsnap-core`**: Shared `Snapshot` IR, `Collector` trait, default-on secret redaction (sensitive keys, HTTP headers, password inputs, JWTs, `Bearer`/`Basic` credentials, provider tokens), hard-coded ADR-006 denylist (with path canonicalization and symlink/reparse checks), char-budgeted `.appsnap.txt` renderer, structured diff engine, and `~/.appsnap` store/history/GC.
- **`appsnap-cdp`**: Pure-Rust loopback-only Chrome DevTools Protocol client (HTTP `/json/list` & `/json/version` discovery, RFC 6455 WebSocket, JSON-RPC 2.0) collecting AX/DOM UI trees, console/pageerror logs, network timing/events, and browser storage (`localStorage`, `sessionStorage`, cookies, IndexedDB, Cache Storage).
- **`appsnap-native`**: Background-only, read-only Windows collectors (ADR-008): top-level window/process discovery, `--remote-debugging-port` detection, COM UI Automation tree with bounded worker slots, IP Helper TCP/UDP sockets, log file tailing, `appsnap run` child stdout/stderr tee, and pure-Rust read-only SQLite + WAL inspection without creating `-shm`/`-wal` sidecars.
- **`appsnap-mcp`**: Stdio JSON-RPC 2.0 MCP server (`appsnap_targets`, `appsnap_see`, `appsnap_capture`, `appsnap_diff`) supporting NDJSON and `Content-Length` framing.
- **`appsnap` CLI**: `clap` CLI (`see`, `capture`, `diff`, `targets`, `run`, `history`, `gc`, `mcp`) with automatic `cdp`, `native`, and `cdp+native` hybrid target routing.
