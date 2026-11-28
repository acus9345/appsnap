//! CDP `[storage]` section collector: `localStorage`, `sessionStorage`,
//! `Network.getCookies`, IndexedDB DB/store counts, and Cache Storage names.

use std::collections::HashMap;
use std::time::Instant;

use appsnap_core::{CollectorError, MAX_STORAGE_ITEMS, Snapshot, StorageItem, StorageKind};
use serde_json::{Value, json};

use crate::client::CdpClient;
use crate::endpoint::extract_security_origin;
use crate::sections::{rpc_deadline, runtime_eval_value};

const MAX_IDB_DATABASES: usize = 50;
const MAX_CACHE_STORES: usize = 50;

type StoreCountEntry = (String, Option<u64>);
type IdbDatabaseStores = (String, Vec<StoreCountEntry>);
type JsIdbCountMap = HashMap<String, HashMap<String, Option<u64>>>;

const WEB_STORAGE_JS: &str = r#"(() => {
  function dump(store) {
    const out = [];
    try {
      const n = Math.min(store.length, 500);
      for (let i = 0; i < n; i++) {
        const k = store.key(i);
        if (k !== null) {
          const v = store.getItem(k);
          out.push([String(k), v === null ? "" : String(v).slice(0, 1024)]);
        }
      }
    } catch (_) {}
    return out;
  }
  return JSON.stringify({
    local: typeof localStorage !== "undefined" ? dump(localStorage) : [],
    session: typeof sessionStorage !== "undefined" ? dump(sessionStorage) : []
  });
})()"#;

const IDB_SUMMARY_JS: &str = r#"(async () => {
  if (typeof indexedDB === "undefined" || typeof indexedDB.databases !== "function") {
    return "[]";
  }
  try {
    const dbs = await indexedDB.databases();
    const out = [];
    for (const info of dbs.slice(0, 50)) {
      if (!info || !info.name) continue;
      const stores = await new Promise((resolve) => {
        try {
          const req = indexedDB.open(info.name);
          req.onerror = () => resolve([]);
          req.onblocked = () => resolve([]);
          req.onsuccess = () => {
            const db = req.result;
            const names = Array.from(db.objectStoreNames || []);
            if (names.length === 0) { db.close(); resolve([]); return; }
            try {
              const tx = db.transaction(names, "readonly");
              const counts = [];
              let pending = names.length;
              for (const sname of names) {
                const cReq = tx.objectStore(sname).count();
                cReq.onsuccess = () => {
                  counts.push({ name: sname, count: Number(cReq.result || 0) });
                  if (--pending === 0) { db.close(); resolve(counts); }
                };
                cReq.onerror = () => {
                  counts.push({ name: sname, count: null });
                  if (--pending === 0) { db.close(); resolve(counts); }
                };
              }
            } catch (_) {
              db.close();
              resolve(names.map(name => ({ name, count: null })));
            }
          };
        } catch (_) { resolve([]); }
      });
      out.push({ name: info.name, stores });
    }
    return JSON.stringify(out);
  } catch (_) {
    return "[]";
  }
})()"#;

const CACHE_STORAGE_JS: &str = r#"(async () => {
  if (typeof caches === "undefined" || typeof caches.keys !== "function") {
    return "[]";
  }
  try {
    const names = await caches.keys();
    return JSON.stringify(names.slice(0, 50));
  } catch (_) {
    return "[]";
  }
})()"#;

/// Collects `[storage]` items (`localStorage`, `sessionStorage`, cookies,
/// IndexedDB summaries, and Cache Storage names) enforcing `MAX_STORAGE_ITEMS`.
pub(crate) fn collect_storage(
    client: &mut CdpClient,
    overall_deadline: Instant,
    timeout_ms: u64,
    out: &mut Snapshot,
) -> Result<(), CollectorError> {
    let origin = out.target.url.as_deref().and_then(extract_security_origin);

    let mut total_seen = out.storage.effective_total();

    collect_web_storage(
        client,
        origin.as_deref(),
        overall_deadline,
        timeout_ms,
        out,
        &mut total_seen,
    )?;
    collect_cookies(client, overall_deadline, timeout_ms, out, &mut total_seen)?;
    collect_indexed_db(
        client,
        origin.as_deref(),
        overall_deadline,
        timeout_ms,
        out,
        &mut total_seen,
    )?;
    collect_cache_storage(
        client,
        origin.as_deref(),
        overall_deadline,
        timeout_ms,
        out,
        &mut total_seen,
    )?;

    if out.storage.truncated {
        out.storage.total_count = Some(total_seen);
    }

    Ok(())
}

fn push_storage_item(out: &mut Snapshot, total_seen: &mut usize, item: StorageItem) {
    *total_seen = total_seen.saturating_add(1);
    if out.storage.items.len() < MAX_STORAGE_ITEMS {
        out.storage.items.push(item);
    } else {
        out.storage.truncated = true;
    }
}

fn collect_web_storage(
    client: &mut CdpClient,
    origin: Option<&str>,
    overall_deadline: Instant,
    timeout_ms: u64,
    out: &mut Snapshot,
    total_seen: &mut usize,
) -> Result<(), CollectorError> {
    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    let Some(val) = runtime_eval_value(client, WEB_STORAGE_JS, false, deadline, timeout_ms)? else {
        return Ok(());
    };

    for (field, kind) in [
        ("local", StorageKind::LocalStorage),
        ("session", StorageKind::SessionStorage),
    ] {
        if let Some(pairs) = val.get(field).and_then(Value::as_array) {
            for pair in pairs {
                let Some(arr) = pair.as_array() else {
                    continue;
                };
                let (Some(k), Some(v)) = (
                    arr.first().and_then(Value::as_str),
                    arr.get(1).and_then(Value::as_str),
                ) else {
                    continue;
                };
                push_storage_item(
                    out,
                    total_seen,
                    StorageItem {
                        kind,
                        scope: origin.map(str::to_string),
                        key: k.to_string(),
                        value: v.to_string(),
                        flags: Vec::new(),
                    },
                );
            }
        }
    }

    Ok(())
}

fn collect_cookies(
    client: &mut CdpClient,
    overall_deadline: Instant,
    timeout_ms: u64,
    out: &mut Snapshot,
    total_seen: &mut usize,
) -> Result<(), CollectorError> {
    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    let resp = match client.call_raw("Network.getCookies", json!({}), deadline, timeout_ms)? {
        Ok(v) => v,
        Err(_) => {
            let deadline = rpc_deadline(overall_deadline, timeout_ms);
            match client.call_raw("Storage.getCookies", json!({}), deadline, timeout_ms)? {
                Ok(v) => v,
                Err(_) => return Ok(()),
            }
        }
    };

    let Some(cookies) = resp.get("cookies").and_then(Value::as_array) else {
        return Ok(());
    };

    for cookie in cookies {
        let Some(name) = cookie.get("name").and_then(Value::as_str) else {
            continue;
        };
        let value = cookie
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let mut flags = Vec::new();
        if cookie
            .get("httpOnly")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            flags.push("HttpOnly".to_string());
        }
        if cookie
            .get("secure")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            flags.push("Secure".to_string());
        }
        if let Some(same_site) = cookie
            .get("sameSite")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            flags.push(format!("SameSite={same_site}"));
        }
        if let Some(domain) = cookie
            .get("domain")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            flags.push(format!("domain={domain}"));
        }
        if let Some(path) = cookie
            .get("path")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != "/")
        {
            flags.push(format!("path={path}"));
        }

        push_storage_item(
            out,
            total_seen,
            StorageItem {
                kind: StorageKind::Cookie,
                scope: None,
                key: name.to_string(),
                value,
                flags,
            },
        );
    }

    Ok(())
}

fn collect_indexed_db(
    client: &mut CdpClient,
    origin: Option<&str>,
    overall_deadline: Instant,
    timeout_ms: u64,
    out: &mut Snapshot,
    total_seen: &mut usize,
) -> Result<(), CollectorError> {
    if let Some(sec_origin) = origin {
        let deadline = rpc_deadline(overall_deadline, timeout_ms);
        if let Ok(resp) = client.call_raw(
            "IndexedDB.requestDatabaseNames",
            json!({ "securityOrigin": sec_origin }),
            deadline,
            timeout_ms,
        )? {
            let db_names: Vec<String> = resp
                .get("databaseNames")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .take(MAX_IDB_DATABASES)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();

            if db_names.is_empty() {
                return Ok(());
            }

            // Collect object stores per DB via CDP IndexedDB.requestDatabase.
            let mut dbs_stores: Vec<IdbDatabaseStores> = Vec::new();
            let mut any_missing_count = false;

            for db_name in db_names {
                let deadline = rpc_deadline(overall_deadline, timeout_ms);
                match client.call_raw(
                    "IndexedDB.requestDatabase",
                    json!({
                        "securityOrigin": sec_origin,
                        "databaseName": db_name,
                    }),
                    deadline,
                    timeout_ms,
                )? {
                    Ok(db_resp) => {
                        let stores = db_resp
                            .pointer("/databaseWithObjectStores/objectStores")
                            .and_then(Value::as_array)
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|s| {
                                        let name = s.get("name")?.as_str()?.to_string();
                                        let count = s
                                            .get("count")
                                            .or_else(|| s.get("entriesCount"))
                                            .and_then(Value::as_u64);
                                        if count.is_none() {
                                            any_missing_count = true;
                                        }
                                        Some((name, count))
                                    })
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        dbs_stores.push((db_name, stores));
                    }
                    Err(_) => {
                        dbs_stores.push((db_name, Vec::new()));
                    }
                }
            }

            // Best-effort JS count enrichment if CDP requestDatabase didn't carry counts.
            if any_missing_count && Instant::now() < overall_deadline {
                let js_counts = fetch_idb_counts_via_js(client, overall_deadline, timeout_ms)?;
                for (db_name, stores) in &mut dbs_stores {
                    if let Some(store_map) = js_counts.get(db_name) {
                        for (sname, count) in stores {
                            if count.is_none() {
                                *count = store_map.get(sname).copied().flatten();
                            }
                        }
                    }
                }
            }

            for (db_name, stores) in dbs_stores {
                let summary = format_idb_stores(&stores);
                push_storage_item(
                    out,
                    total_seen,
                    StorageItem {
                        kind: StorageKind::IndexedDb,
                        scope: Some(sec_origin.to_string()),
                        key: db_name,
                        value: summary,
                        flags: Vec::new(),
                    },
                );
            }
            return Ok(());
        }
    }

    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    if let Some(Value::Array(dbs)) =
        runtime_eval_value(client, IDB_SUMMARY_JS, true, deadline, timeout_ms)?
    {
        for db in dbs.into_iter().take(MAX_IDB_DATABASES) {
            let Some(db_name) = db.get("name").and_then(Value::as_str) else {
                continue;
            };
            let stores: Vec<StoreCountEntry> = db
                .get("stores")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|s| {
                            let name = s.get("name")?.as_str()?.to_string();
                            let count = s.get("count").and_then(Value::as_u64);
                            Some((name, count))
                        })
                        .collect()
                })
                .unwrap_or_default();

            push_storage_item(
                out,
                total_seen,
                StorageItem {
                    kind: StorageKind::IndexedDb,
                    scope: origin.map(str::to_string),
                    key: db_name.to_string(),
                    value: format_idb_stores(&stores),
                    flags: Vec::new(),
                },
            );
        }
    }

    Ok(())
}

fn fetch_idb_counts_via_js(
    client: &mut CdpClient,
    overall_deadline: Instant,
    timeout_ms: u64,
) -> Result<JsIdbCountMap, CollectorError> {
    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    let mut map = HashMap::new();
    if let Some(Value::Array(dbs)) =
        runtime_eval_value(client, IDB_SUMMARY_JS, true, deadline, timeout_ms)?
    {
        for db in dbs {
            let Some(name) = db.get("name").and_then(Value::as_str) else {
                continue;
            };
            let mut store_map = HashMap::new();
            if let Some(stores) = db.get("stores").and_then(Value::as_array) {
                for s in stores {
                    if let Some(sname) = s.get("name").and_then(Value::as_str) {
                        store_map.insert(sname.to_string(), s.get("count").and_then(Value::as_u64));
                    }
                }
            }
            map.insert(name.to_string(), store_map);
        }
    }
    Ok(map)
}

fn format_idb_stores(stores: &[StoreCountEntry]) -> String {
    if stores.is_empty() {
        return "(no stores)".to_string();
    }
    stores
        .iter()
        .map(|(name, count)| match count {
            Some(n) => format!("{name}({n})"),
            None => name.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn collect_cache_storage(
    client: &mut CdpClient,
    origin: Option<&str>,
    overall_deadline: Instant,
    timeout_ms: u64,
    out: &mut Snapshot,
    total_seen: &mut usize,
) -> Result<(), CollectorError> {
    if let Some(sec_origin) = origin {
        let deadline = rpc_deadline(overall_deadline, timeout_ms);
        if let Ok(resp) = client.call_raw(
            "CacheStorage.requestCacheNames",
            json!({ "securityOrigin": sec_origin }),
            deadline,
            timeout_ms,
        )? {
            if let Some(caches) = resp.get("caches").and_then(Value::as_array) {
                for cache in caches.iter().take(MAX_CACHE_STORES) {
                    let Some(cache_name) = cache.get("cacheName").and_then(Value::as_str) else {
                        continue;
                    };
                    let cache_id = cache.get("cacheId").and_then(Value::as_str);
                    let mut value = "cache".to_string();

                    if let Some(cid) = cache_id {
                        let deadline = rpc_deadline(overall_deadline, timeout_ms);
                        if let Ok(entries_resp) = client.call_raw(
                            "CacheStorage.requestEntries",
                            json!({
                                "cacheId": cid,
                                "skipCount": 0,
                                "pageSize": 1,
                            }),
                            deadline,
                            timeout_ms,
                        )? {
                            if let Some(count) = entries_resp
                                .get("returnCount")
                                .and_then(Value::as_u64)
                                .or_else(|| {
                                    entries_resp
                                        .get("cacheDataEntries")
                                        .and_then(Value::as_array)
                                        .map(|a| a.len() as u64)
                                })
                            {
                                value = format!("{count} entries");
                            }
                        }
                    }

                    push_storage_item(
                        out,
                        total_seen,
                        StorageItem {
                            kind: StorageKind::CacheStorage,
                            scope: Some(sec_origin.to_string()),
                            key: cache_name.to_string(),
                            value,
                            flags: Vec::new(),
                        },
                    );
                }
            }
            return Ok(());
        }
    }

    let deadline = rpc_deadline(overall_deadline, timeout_ms);
    if let Some(Value::Array(names)) =
        runtime_eval_value(client, CACHE_STORAGE_JS, true, deadline, timeout_ms)?
    {
        for name in names.into_iter().take(MAX_CACHE_STORES) {
            if let Some(cache_name) = name.as_str() {
                push_storage_item(
                    out,
                    total_seen,
                    StorageItem {
                        kind: StorageKind::CacheStorage,
                        scope: origin.map(str::to_string),
                        key: cache_name.to_string(),
                        value: "cache".to_string(),
                        flags: Vec::new(),
                    },
                );
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::IDB_SUMMARY_JS;

    #[test]
    fn idb_summary_js_handles_onblocked() {
        assert!(
            IDB_SUMMARY_JS.contains("req.onblocked = () => resolve([])"),
            "IDB_SUMMARY_JS must attach an onblocked handler so blocked opens do not hang"
        );
    }
}
