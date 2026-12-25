//! Default-on secret redactor for snapshots, free text, URLs, and key/value pairs.

use std::sync::LazyLock;

use regex::{Captures, Regex};

use crate::model::{LogEntry, LogsSection, Snapshot, StorageKind};

const SENSITIVE_KEY_TOKENS: &[&str] = &[
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "session",
    "sessid",
    "sess",
    "sid",
    "csrf",
    "xsrf",
    "cookie",
    "jwt",
    "api_key",
    "apikey",
    "bearer",
    "credential",
    "private_key",
    "access_key",
    "refresh_key",
];

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "proxy-authorization",
];

static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}")
        .expect("valid JWT regex")
});

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}").expect("valid Bearer regex")
});

static BASIC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}").expect("valid Basic regex"));

static PROVIDER_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pou]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})\b",
    )
    .expect("valid provider key regex")
});

static INLINE_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?im)\b(authorization|cookie|set-cookie|x-api-key|proxy-authorization)\s*:\s*[^\r\n]+",
    )
    .expect("valid inline header regex")
});

static URL_USERINFO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(https?|wss?|ftp)://([^/\s@]+)@").expect("valid URL userinfo regex")
});

static QUERY_PARAM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([?&])([A-Za-z0-9_.-]+)=([^&#\s]+)").expect("valid query param regex")
});

static KV_ASSIGN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(^|[\s?&;,])([A-Za-z0-9_.-]+)=("[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*'|[^\s&#,;'"<>]+)"#,
    )
    .expect("valid kv assignment regex")
});

static REDACTED_SENTINEL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^<REDACTED(?::[a-z0-9_]+)?>$").expect("valid redacted sentinel regex")
});

pub(crate) fn is_exact_redacted_sentinel(value: &str) -> bool {
    REDACTED_SENTINEL_RE.is_match(value.trim())
}

static JSON_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""([A-Za-z0-9_.-]+)"\s*:\s*"([^"\\]*(?:\\.[^"\\]*)*)""#)
        .expect("valid JSON kv regex")
});

/// Returns `true` if a key or field name indicates a secret/credential.
#[must_use]
pub fn is_sensitive_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('-', "_");
    if normalized.is_empty() {
        return false;
    }
    SENSITIVE_KEY_TOKENS.iter().any(|token| match *token {
        "pwd" | "sid" | "sess" => {
            // Avoid false positives on unrelated words like `sidebar`, `inside`, or `assessment`.
            normalized.split(['_', '.']).any(|seg| seg == *token)
        }
        "auth" => {
            normalized.contains("auth")
                && !normalized.split(['_', '.']).all(|seg| {
                    !seg.contains("auth")
                        || matches!(
                            seg,
                            "author" | "authors" | "authored" | "authoring" | "authorship"
                        )
                })
        }
        _ => normalized.contains(token),
    })
}

/// Returns `true` if an HTTP header name must always be redacted.
#[must_use]
pub fn is_sensitive_header(header: &str) -> bool {
    let normalized = header.trim().to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&normalized.as_str())
}

/// Classifies a value if it directly contains a recognized secret token format.
#[must_use]
pub fn classify_secret_value(value: &str) -> Option<&'static str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if JWT_RE.is_match(trimmed) {
        return Some("jwt");
    }
    if BEARER_RE.is_match(trimmed) {
        return Some("bearer");
    }
    if BASIC_RE.is_match(trimmed) {
        return Some("basic");
    }
    if PROVIDER_KEY_RE.is_match(trimmed) {
        return Some("api_key");
    }
    None
}

/// Redacts a key/value pair (e.g., storage item, metadata entry, or form value).
#[must_use]
pub fn redact_key_value(key: &str, value: &str) -> String {
    let trimmed = value.trim();
    if is_exact_redacted_sentinel(trimmed) {
        return trimmed.to_string();
    }
    if is_sensitive_header(key) {
        if let Some(kind) = classify_secret_value(trimmed) {
            return format!("<REDACTED:{kind}>");
        }
        return "<REDACTED:header>".to_string();
    }
    if is_sensitive_key(key) {
        if let Some(kind) = classify_secret_value(trimmed) {
            return format!("<REDACTED:{kind}>");
        }
        return "<REDACTED>".to_string();
    }
    redact_text(value)
}

/// Redacts URL userinfo (`user:pass@host`) and sensitive query parameters.
#[must_use]
pub fn redact_url(url: &str) -> String {
    let with_userinfo = URL_USERINFO_RE.replace_all(url, "$1://<REDACTED>@");
    let with_query = QUERY_PARAM_RE.replace_all(&with_userinfo, |caps: &Captures<'_>| {
        let sep = &caps[1];
        let key = &caps[2];
        let val = &caps[3];
        if is_exact_redacted_sentinel(val) {
            return caps[0].to_string();
        }
        if is_sensitive_key(key) || classify_secret_value(val).is_some() {
            let tag = classify_secret_value(val)
                .map(|k| format!("<REDACTED:{k}>"))
                .unwrap_or_else(|| "<REDACTED>".to_string());
            format!("{sep}{key}={tag}")
        } else {
            caps[0].to_string()
        }
    });
    redact_token_patterns(&with_query)
}

/// Redacts secrets embedded inside free-form text (logs, errors, JSON bodies).
#[must_use]
pub fn redact_text(input: &str) -> String {
    if input.is_empty() {
        return String::new();
    }

    // 1. Inline sensitive HTTP headers (e.g., `Authorization: Bearer ...`).
    let step1 = INLINE_HEADER_RE.replace_all(input, |caps: &Captures<'_>| {
        format!("{}: <REDACTED:header>", &caps[1])
    });

    // 2. URL credentials, query parameters, and inline `key=value` assignments.
    let step2 = URL_USERINFO_RE.replace_all(&step1, "$1://<REDACTED>@");
    let step3 = KV_ASSIGN_RE.replace_all(&step2, |caps: &Captures<'_>| {
        let sep = &caps[1];
        let key = &caps[2];
        let raw_val = &caps[3];
        let (quote, inner) = if raw_val.len() >= 2
            && ((raw_val.starts_with('"') && raw_val.ends_with('"'))
                || (raw_val.starts_with('\'') && raw_val.ends_with('\'')))
        {
            (&raw_val[..1], &raw_val[1..raw_val.len() - 1])
        } else {
            ("", raw_val)
        };
        if is_exact_redacted_sentinel(inner) {
            return caps[0].to_string();
        }
        if is_sensitive_key(key) || classify_secret_value(inner).is_some() {
            let tag = classify_secret_value(inner)
                .map(|k| format!("<REDACTED:{k}>"))
                .unwrap_or_else(|| "<REDACTED>".to_string());
            format!("{sep}{key}={quote}{tag}{quote}")
        } else {
            caps[0].to_string()
        }
    });

    // 3. Inline JSON string fields with sensitive key names.
    let step4 = JSON_KV_RE.replace_all(&step3, |caps: &Captures<'_>| {
        let key = &caps[1];
        let val = &caps[2];
        if is_sensitive_key(key) {
            let redacted = redact_key_value(key, val);
            format!(r#""{key}": "{redacted}""#)
        } else {
            caps[0].to_string()
        }
    });

    // 4. Standalone JWTs, Bearer/Basic headers, and provider API keys.
    redact_token_patterns(&step4)
}

fn redact_token_patterns(input: &str) -> String {
    let step1 = JWT_RE.replace_all(input, "<REDACTED:jwt>");
    let step2 = BEARER_RE.replace_all(&step1, "Bearer <REDACTED:bearer>");
    let step3 = BASIC_RE.replace_all(&step2, "Basic <REDACTED:basic>");
    PROVIDER_KEY_RE
        .replace_all(&step3, "<REDACTED:api_key>")
        .into_owned()
}

/// Redacts secrets in a single [`LogEntry`] in place.
pub fn redact_log_entry(entry: &mut LogEntry) {
    entry.message = redact_text(&entry.message);
    if let Some(loc) = entry.location.as_mut() {
        *loc = redact_url(loc);
    }
}

/// Redacts secrets across all entries in a [`LogsSection`] in place.
pub fn redact_logs_section(section: &mut LogsSection) {
    for entry in &mut section.entries {
        redact_log_entry(entry);
    }
}

/// Redacts all sensitive values across an entire `Snapshot` in place.
pub fn redact_snapshot(snapshot: &mut Snapshot) {
    snapshot.target.label = redact_text(&snapshot.target.label);
    if let Some(url) = snapshot.target.url.as_mut() {
        *url = redact_url(url);
    }
    if let Some(title) = snapshot.target.title.as_mut() {
        *title = redact_text(title);
    }
    for (key, value) in &mut snapshot.target.extra {
        *value = redact_key_value(key, value);
    }

    for node in &mut snapshot.ui.nodes {
        let is_password_role = node.role.eq_ignore_ascii_case("password")
            || node
                .states
                .iter()
                .any(|s| s.eq_ignore_ascii_case("protected") || s.eq_ignore_ascii_case("password"));
        if let Some(val) = node.value.as_mut() {
            if is_password_role {
                *val = "<REDACTED>".to_string();
            } else {
                *val = redact_key_value(&node.name, val);
            }
        }
        node.name = redact_text(&node.name);
    }

    redact_logs_section(&mut snapshot.logs);

    for req in &mut snapshot.network.requests {
        req.url = redact_url(&req.url);
        if let Some(err) = req.error.as_mut() {
            *err = redact_text(err);
        }
        for (h_name, h_val) in &mut req.headers {
            *h_val = redact_key_value(h_name, h_val);
        }
        if let Some(body) = req.body_preview.as_mut() {
            *body = redact_text(body);
        }
    }

    for item in &mut snapshot.storage.items {
        if let Some(scope) = item.scope.as_mut() {
            *scope = redact_text(&redact_url(scope));
        }
        if item.kind == StorageKind::Cookie {
            let trimmed = item.value.trim();
            if is_exact_redacted_sentinel(trimmed) {
                item.value = trimmed.to_string();
            } else if let Some(kind) = classify_secret_value(trimmed) {
                item.value = format!("<REDACTED:{kind}>");
            } else {
                item.value = "<REDACTED>".to_string();
            }
        } else {
            item.value = redact_key_value(&item.key, &item.value);
        }
        for flag in &mut item.flags {
            *flag = redact_text(flag);
        }
    }

    for alert in &mut snapshot.metrics.alerts {
        alert.message = redact_text(&alert.message);
    }

    for warn in &mut snapshot.warnings {
        *warn = redact_text(warn);
    }

    snapshot.redacted = true;
}
