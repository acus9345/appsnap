//! Chrome DevTools Protocol (CDP) JSON-RPC 2.0 session over `WsStream`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use appsnap_core::CollectorError;
use serde_json::{Value, json};

use crate::endpoint::CdpEndpoint;
use crate::ws::{WsMessage, WsStream};

/// Hard upper bound on buffered unsolicited CDP events per session so a noisy
/// page cannot exhaust memory during a watch window.
const MAX_BUFFERED_EVENTS: usize = 4_096;

/// An unsolicited CDP event pushed by the target (`{"method": ..., "params": ...}`).
#[derive(Debug, Clone, PartialEq)]
pub struct CdpEvent {
    pub method: String,
    pub params: Value,
}

/// A well-formed JSON-RPC 2.0 error returned by the CDP peer while the
/// WebSocket transport remains synchronized and usable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdpRpcError {
    pub method: String,
    pub code: i64,
    pub message: String,
}

impl std::fmt::Display for CdpRpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "CDP `{}` error ({}): {}",
            self.method, self.code, self.message
        )
    }
}

/// Synchronous CDP JSON-RPC 2.0 client over a pure-Rust RFC 6455 WebSocket.
pub struct CdpClient {
    ws: WsStream,
    next_id: u64,
    events: VecDeque<CdpEvent>,
}

impl CdpClient {
    /// Connects to a `ws://` CDP debugger endpoint within `timeout_ms`.
    pub fn connect(
        endpoint: &CdpEndpoint,
        timeout_ms: u64,
        max_frame_bytes: usize,
        allow_remote: bool,
    ) -> Result<Self, CollectorError> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
        Self::connect_until(
            endpoint,
            deadline,
            timeout_ms,
            max_frame_bytes,
            allow_remote,
        )
    }

    /// Connects to a `ws://` CDP debugger endpoint with an explicit `deadline`.
    pub fn connect_until(
        endpoint: &CdpEndpoint,
        deadline: Instant,
        timeout_ms: u64,
        max_frame_bytes: usize,
        allow_remote: bool,
    ) -> Result<Self, CollectorError> {
        let ws = WsStream::connect(
            endpoint,
            deadline,
            timeout_ms,
            max_frame_bytes,
            allow_remote,
        )?;
        Ok(Self {
            ws,
            next_id: 1,
            events: VecDeque::new(),
        })
    }

    /// Invokes a CDP method and waits for its matching JSON-RPC response, buffering
    /// any interleaved CDP events for later inspection.
    pub fn call(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<Value, CollectorError> {
        match self.call_raw(method, params, deadline, timeout_ms)? {
            Ok(val) => Ok(val),
            Err(rpc_err) => Err(CollectorError::Protocol(rpc_err.to_string())),
        }
    }

    /// Invokes a CDP method while distinguishing transport/framing errors
    /// (`Err(CollectorError)`) from well-formed peer JSON-RPC errors
    /// (`Ok(Err(CdpRpcError))`), so callers can safely fall back on unsupported
    /// CDP domains without swallowing broken connections or oversized frames.
    pub fn call_raw(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<Result<Value, CdpRpcError>, CollectorError> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);

        let req = if params.is_null() {
            json!({
                "id": id,
                "method": method,
            })
        } else {
            json!({
                "id": id,
                "method": method,
                "params": params,
            })
        };

        let serialized = serde_json::to_string(&req).map_err(|err| {
            CollectorError::Protocol(format!("failed to serialize CDP call `{method}`: {err}"))
        })?;
        self.ws.send_text(&serialized, deadline, timeout_ms)?;

        loop {
            let msg = self.ws.read_message(deadline, timeout_ms)?;
            let WsMessage::Text(text) = msg else {
                continue;
            };
            let parsed: Value = serde_json::from_str(&text).map_err(|err| {
                CollectorError::Protocol(format!("invalid JSON in CDP message: {err}"))
            })?;

            if let Some(resp_id) = parsed.get("id").and_then(Value::as_u64) {
                if resp_id != id {
                    continue;
                }
                if let Some(err_obj) = parsed.get("error") {
                    let code = err_obj.get("code").and_then(Value::as_i64).unwrap_or(0);
                    let message = err_obj
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown CDP error")
                        .to_string();
                    return Ok(Err(CdpRpcError {
                        method: method.to_string(),
                        code,
                        message,
                    }));
                }
                return Ok(Ok(parsed
                    .get("result")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(serde_json::Map::new()))));
            }

            if let Some(ev_method) = parsed.get("method").and_then(Value::as_str) {
                let ev_params = parsed
                    .get("params")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
                self.push_event(CdpEvent {
                    method: ev_method.to_string(),
                    params: ev_params,
                });
            }
        }
    }

    /// Drains all events buffered so far without performing network I/O.
    pub fn drain_events(&mut self) -> Vec<CdpEvent> {
        self.events.drain(..).collect()
    }

    /// Collects buffered events plus any new incoming events over `watch_duration`
    /// (bounded by `hard_deadline`). Reaches the end of the watch window cleanly
    /// without returning a timeout error.
    pub fn poll_events(
        &mut self,
        watch_duration: Duration,
        hard_deadline: Instant,
        timeout_ms: u64,
    ) -> Result<Vec<CdpEvent>, CollectorError> {
        let (events, _closed) =
            self.poll_events_with_status(watch_duration, hard_deadline, timeout_ms)?;
        Ok(events)
    }

    /// Collects buffered events plus new incoming events over `watch_duration`
    /// and reports whether the remote WebSocket closed cleanly (`closed = true`).
    pub fn poll_events_with_status(
        &mut self,
        watch_duration: Duration,
        hard_deadline: Instant,
        timeout_ms: u64,
    ) -> Result<(Vec<CdpEvent>, bool), CollectorError> {
        let mut closed = false;
        if !watch_duration.is_zero() {
            let watch_end = (Instant::now() + watch_duration).min(hard_deadline);
            while Instant::now() < watch_end {
                match self.ws.read_message(watch_end, timeout_ms) {
                    Ok(WsMessage::Text(text)) => {
                        if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
                            if parsed.get("id").is_none() {
                                if let Some(ev_method) =
                                    parsed.get("method").and_then(Value::as_str)
                                {
                                    let ev_params = parsed
                                        .get("params")
                                        .cloned()
                                        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
                                    self.push_event(CdpEvent {
                                        method: ev_method.to_string(),
                                        params: ev_params,
                                    });
                                }
                            }
                        }
                    }
                    Ok(WsMessage::Binary(_)) => {}
                    Err(CollectorError::Timeout { .. }) => break,
                    Err(CollectorError::Connection(_)) => {
                        closed = true;
                        break;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        Ok((self.drain_events(), closed))
    }

    /// Sends a polite close frame and drops the connection.
    pub fn close(mut self) {
        let deadline = Instant::now() + Duration::from_millis(200);
        self.ws.send_close(deadline, 200);
    }

    fn push_event(&mut self, event: CdpEvent) {
        if self.events.len() >= MAX_BUFFERED_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }
}
