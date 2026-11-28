//! CDP section collectors (`[ui]`, `[logs]`, `[network]`, `[storage]`).

pub(crate) mod logs;
pub(crate) mod network;
pub(crate) mod storage;
pub(crate) mod ui;

use std::time::{Duration, Instant};

use appsnap_core::CollectorError;
use serde_json::{Value, json};

use crate::client::CdpClient;

/// Computes the deadline for a single RPC bounded by both the overall deadline
/// and `timeout_ms`.
pub(crate) fn rpc_deadline(overall_deadline: Instant, timeout_ms: u64) -> Instant {
    let per_rpc = Instant::now() + Duration::from_millis(timeout_ms.max(1));
    per_rpc.min(overall_deadline)
}

/// Evaluates a JavaScript expression returning a JSON-serializable value via
/// `Runtime.evaluate`.
///
/// Transport/framing/timeout failures return `Err(CollectorError)`.
/// Synchronized CDP RPC errors or JS exceptions return `Ok(None)`.
pub(crate) fn runtime_eval_value(
    client: &mut CdpClient,
    expression: &str,
    await_promise: bool,
    deadline: Instant,
    timeout_ms: u64,
) -> Result<Option<Value>, CollectorError> {
    let res = match client.call_raw(
        "Runtime.evaluate",
        json!({
            "expression": expression,
            "returnByValue": true,
            "awaitPromise": await_promise,
            "silent": true,
        }),
        deadline,
        timeout_ms,
    )? {
        Ok(val) => val,
        Err(_) => return Ok(None),
    };

    if res.get("exceptionDetails").is_some() {
        return Ok(None);
    }

    let Some(result_obj) = res.get("result") else {
        return Ok(None);
    };

    if let Some(val) = result_obj.get("value") {
        // Support both direct JSON values and JSON-stringified payloads.
        if let Some(s) = val.as_str() {
            if let Ok(parsed) = serde_json::from_str::<Value>(s) {
                return Ok(Some(parsed));
            }
        }
        return Ok(Some(val.clone()));
    }

    Ok(None)
}
