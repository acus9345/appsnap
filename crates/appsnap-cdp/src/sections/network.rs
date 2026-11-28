//! CDP `[network]` section collector: one-shot Performance Resource Timing +
//! live `Network.*` events and optional truncated response bodies.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Instant;

use appsnap_core::{CaptureOptions, CollectorError, MAX_NETWORK_ENTRIES, NetRequest, Snapshot};
use serde_json::{Value, json};

use crate::client::{CdpClient, CdpEvent};
use crate::sections::{rpc_deadline, runtime_eval_value};

const MAX_BODY_PREVIEW_CHARS: usize = 512;
const MAX_BODY_FETCH_REQUESTS: usize = 25;

const PERF_RESOURCES_JS: &str = r#"(() => {
  if (typeof performance === "undefined" || typeof performance.getEntriesByType !== "function") {
    return "[]";
  }
  const entries = performance.getEntriesByType("resource") || [];
  const slice = entries.slice(-500);
  return JSON.stringify(slice.map(e => ({
    name: String(e.name || ""),
    duration: Number(e.duration || 0),
    transferSize: Number(e.transferSize || 0),
    encodedBodySize: Number(e.encodedBodySize || 0),
    responseStatus: Number(e.responseStatus || 0)
  })));
})()"#;

struct TrackedRequest {
    request_id: String,
    req: NetRequest,
    start_ts: Option<f64>,
    finished: bool,
}

/// Collects `[network]` requests from live CDP `Network.*` events (with optional
/// truncated bodies when `opts.include_bodies`) and merges one-shot Performance
/// Resource Timing entries.
pub(crate) fn collect_network(
    client: &mut CdpClient,
    events: &[CdpEvent],
    opts: &CaptureOptions,
    overall_deadline: Instant,
    timeout_ms: u64,
    out: &mut Snapshot,
) -> Result<(), CollectorError> {
    let mut tracked_order: Vec<String> = Vec::new();
    let mut tracked: HashMap<String, TrackedRequest> = HashMap::new();

    for event in events {
        match event.method.as_str() {
            "Network.requestWillBeSent" => {
                let Some(req_id) = event.params.get("requestId").and_then(Value::as_str) else {
                    continue;
                };
                let req_obj = event.params.get("request");
                let method = req_obj
                    .and_then(|r| r.get("method"))
                    .and_then(Value::as_str)
                    .unwrap_or("GET")
                    .to_ascii_uppercase();
                let url = req_obj
                    .and_then(|r| r.get("url"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if url.is_empty() {
                    continue;
                }
                let mut headers = BTreeMap::new();
                if let Some(h) = req_obj.and_then(|r| r.get("headers")) {
                    merge_headers(h, &mut headers);
                }
                let start_ts = event.params.get("timestamp").and_then(Value::as_f64);

                let entry = tracked.entry(req_id.to_string()).or_insert_with(|| {
                    tracked_order.push(req_id.to_string());
                    TrackedRequest {
                        request_id: req_id.to_string(),
                        req: NetRequest {
                            method: method.clone(),
                            url: url.clone(),
                            status: None,
                            duration_ms: None,
                            bytes: None,
                            failed: false,
                            error: None,
                            headers: BTreeMap::new(),
                            body_preview: None,
                        },
                        start_ts,
                        finished: false,
                    }
                });
                entry.req.method = method;
                entry.req.url = url;
                entry.req.headers.extend(headers);
                if entry.start_ts.is_none() {
                    entry.start_ts = start_ts;
                }
            }
            "Network.responseReceived" => {
                let Some(req_id) = event.params.get("requestId").and_then(Value::as_str) else {
                    continue;
                };
                let Some(resp) = event.params.get("response") else {
                    continue;
                };
                let status = resp
                    .get("status")
                    .and_then(Value::as_u64)
                    .and_then(|s| u16::try_from(s).ok());
                let status_text = resp
                    .get("statusText")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let url = resp
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let bytes = resp
                    .get("encodedDataLength")
                    .and_then(Value::as_f64)
                    .filter(|&v| v > 0.0)
                    .map(|v| v.round() as u64);

                let entry = tracked.entry(req_id.to_string()).or_insert_with(|| {
                    tracked_order.push(req_id.to_string());
                    TrackedRequest {
                        request_id: req_id.to_string(),
                        req: NetRequest {
                            method: "GET".to_string(),
                            url: url.clone(),
                            status: None,
                            duration_ms: None,
                            bytes: None,
                            failed: false,
                            error: None,
                            headers: BTreeMap::new(),
                            body_preview: None,
                        },
                        start_ts: event.params.get("timestamp").and_then(Value::as_f64),
                        finished: false,
                    }
                });

                if entry.req.url.is_empty() && !url.is_empty() {
                    entry.req.url = url;
                }
                if let Some(code) = status {
                    entry.req.status = Some(code);
                    if code >= 400 {
                        entry.req.failed = true;
                        if entry.req.error.is_none() {
                            entry.req.error = status_text;
                        }
                    }
                }
                if let Some(b) = bytes {
                    entry.req.bytes = Some(b);
                }
                if let Some(h) = resp.get("headers") {
                    merge_headers(h, &mut entry.req.headers);
                }
            }
            "Network.loadingFinished" => {
                let Some(req_id) = event.params.get("requestId").and_then(Value::as_str) else {
                    continue;
                };
                if let Some(entry) = tracked.get_mut(req_id) {
                    entry.finished = true;
                    if let (Some(start), Some(end)) = (
                        entry.start_ts,
                        event.params.get("timestamp").and_then(Value::as_f64),
                    ) {
                        if end >= start {
                            entry.req.duration_ms = Some(((end - start) * 1000.0).round() as u64);
                        }
                    }
                    if let Some(len) = event
                        .params
                        .get("encodedDataLength")
                        .and_then(Value::as_f64)
                        .filter(|&v| v >= 0.0)
                    {
                        entry.req.bytes = Some(len.round() as u64);
                    }
                }
            }
            "Network.loadingFailed" => {
                let Some(req_id) = event.params.get("requestId").and_then(Value::as_str) else {
                    continue;
                };
                if let Some(entry) = tracked.get_mut(req_id) {
                    entry.req.failed = true;
                    let err_text = event
                        .params
                        .get("errorText")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .or_else(|| {
                            event
                                .params
                                .get("canceled")
                                .and_then(Value::as_bool)
                                .filter(|&c| c)
                                .map(|_| "canceled".to_string())
                        });
                    if err_text.is_some() {
                        entry.req.error = err_text;
                    }
                    if let (Some(start), Some(end)) = (
                        entry.start_ts,
                        event.params.get("timestamp").and_then(Value::as_f64),
                    ) {
                        if end >= start {
                            entry.req.duration_ms = Some(((end - start) * 1000.0).round() as u64);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let mut live_requests: Vec<TrackedRequest> = tracked_order
        .into_iter()
        .filter_map(|id| tracked.remove(&id))
        .collect();

    if opts.include_bodies && !live_requests.is_empty() {
        fetch_response_bodies(client, &mut live_requests, overall_deadline, timeout_ms)?;
    }

    let mut seen_live_urls: HashSet<String> = HashSet::with_capacity(live_requests.len());
    let mut combined: Vec<NetRequest> = Vec::with_capacity(live_requests.len());
    for item in live_requests {
        seen_live_urls.insert(item.req.url.clone());
        combined.push(item.req);
    }

    // One-shot Performance Resource Timing entries (deduped against live requests).
    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    if let Some(Value::Array(items)) =
        runtime_eval_value(client, PERF_RESOURCES_JS, false, deadline, timeout_ms)?
    {
        for item in items {
            let Some(url) = item
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if seen_live_urls.contains(url) {
                continue;
            }
            let status = item
                .get("responseStatus")
                .and_then(Value::as_u64)
                .filter(|&c| c > 0)
                .and_then(|c| u16::try_from(c).ok());
            let duration_ms = item
                .get("duration")
                .and_then(Value::as_f64)
                .filter(|&d| d.is_finite() && d >= 0.0)
                .map(|d| d.round() as u64);
            let transfer = item
                .get("transferSize")
                .and_then(Value::as_u64)
                .filter(|&b| b > 0);
            let encoded = item
                .get("encodedBodySize")
                .and_then(Value::as_u64)
                .filter(|&b| b > 0);
            let failed = status.is_some_and(|c| c >= 400);

            combined.push(NetRequest {
                method: "GET".to_string(),
                url: url.to_string(),
                status,
                duration_ms,
                bytes: transfer.or(encoded),
                failed,
                error: None,
                headers: BTreeMap::new(),
                body_preview: None,
            });
        }
    }

    if combined.is_empty() {
        return Ok(());
    }

    let prev_total = out.network.effective_total_requests();
    let new_total = prev_total.saturating_add(combined.len());
    out.network.requests.extend(combined);

    if out.network.requests.len() > MAX_NETWORK_ENTRIES {
        let drop_count = out.network.requests.len() - MAX_NETWORK_ENTRIES;
        out.network.requests.drain(..drop_count);
        out.network.total_requests = Some(new_total);
        out.network.truncated = true;
    } else if out.network.truncated {
        out.network.total_requests = Some(new_total);
    }

    Ok(())
}

fn fetch_response_bodies(
    client: &mut CdpClient,
    requests: &mut [TrackedRequest],
    overall_deadline: Instant,
    timeout_ms: u64,
) -> Result<(), CollectorError> {
    // Prioritize failed/error responses first, then newest finished responses.
    let mut indices: Vec<usize> = requests
        .iter()
        .enumerate()
        .filter(|(_, r)| r.finished || r.req.status.is_some())
        .map(|(i, _)| i)
        .collect();

    indices.sort_by_key(|&i| {
        let is_err = requests[i].req.is_failed_or_error();
        (!is_err, std::cmp::Reverse(i))
    });
    indices.truncate(MAX_BODY_FETCH_REQUESTS);

    for idx in indices {
        if Instant::now() >= overall_deadline {
            break;
        }
        let req_id = requests[idx].request_id.clone();
        let deadline = rpc_deadline(overall_deadline, timeout_ms);
        if let Ok(val) = client.call_raw(
            "Network.getResponseBody",
            json!({ "requestId": req_id }),
            deadline,
            timeout_ms,
        )? {
            let body = val.get("body").and_then(Value::as_str).unwrap_or("");
            let base64 = val
                .get("base64Encoded")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !body.is_empty() {
                let preview = if base64 {
                    format!("<base64 {} bytes>", body.len())
                } else {
                    truncate_preview(body, MAX_BODY_PREVIEW_CHARS)
                };
                requests[idx].req.body_preview = Some(preview);
            }
        }
    }

    Ok(())
}

fn merge_headers(raw: &Value, target: &mut BTreeMap<String, String>) {
    let Some(obj) = raw.as_object() else {
        return;
    };
    for (k, v) in obj {
        let rendered = match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => continue,
        };
        target.insert(k.clone(), rendered);
    }
}

fn truncate_preview(input: &str, max_chars: usize) -> String {
    for (count, (byte_idx, _)) in input.char_indices().enumerate() {
        if count == max_chars {
            let mut out = input[..byte_idx].to_string();
            out.push('…');
            return out;
        }
    }
    input.to_string()
}
