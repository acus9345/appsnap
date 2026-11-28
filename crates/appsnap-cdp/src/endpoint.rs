//! CDP endpoint parsing, validation, and loopback-only safety guard.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

use appsnap_core::CollectorError;

/// Transport scheme for a parsed CDP endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointScheme {
    Http,
    Ws,
}

/// Parsed and validated CDP HTTP or WebSocket endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdpEndpoint {
    pub scheme: EndpointScheme,
    /// Hostname or IP literal without IPv6 brackets.
    pub host: String,
    pub port: u16,
    /// Request target path (always starts with `/`, may include `?query`).
    pub path: String,
}

impl CdpEndpoint {
    /// Parses a user-supplied `--cdp` endpoint string into a `CdpEndpoint`.
    ///
    /// Accepted forms:
    /// - `"9222"` -> `http://127.0.0.1:9222/`
    /// - `"127.0.0.1:9222"` or `"localhost:9222"` or `"[::1]:9222"` -> `http://.../`
    /// - `"http://127.0.0.1:9222/json/list"`
    /// - `"ws://127.0.0.1:9222/devtools/page/ID"`
    pub fn parse(raw: &str) -> Result<Self, CollectorError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CollectorError::Connection(
                "CDP endpoint must not be empty".to_string(),
            ));
        }
        if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(CollectorError::Connection(format!(
                "invalid whitespace or control characters in CDP endpoint `{trimmed}`"
            )));
        }

        // Strip URL fragment (`#...`), which is never transmitted over HTTP/WS.
        let trimmed = trimmed.split('#').next().unwrap_or(trimmed);

        // Bare port shorthand: e.g. "9222"
        if trimmed.bytes().all(|b| b.is_ascii_digit()) {
            let port: u16 = trimmed
                .parse()
                .map_err(|_| CollectorError::Connection(format!("invalid CDP port `{trimmed}`")))?;
            if port == 0 {
                return Err(CollectorError::Connection(
                    "CDP port must be non-zero".to_string(),
                ));
            }
            return Ok(Self {
                scheme: EndpointScheme::Http,
                host: "127.0.0.1".to_string(),
                port,
                path: "/".to_string(),
            });
        }

        let (scheme, rest, default_port) =
            if let Some(r) = strip_prefix_ignore_ascii_case(trimmed, "http://") {
                (EndpointScheme::Http, r, 80u16)
            } else if let Some(r) = strip_prefix_ignore_ascii_case(trimmed, "ws://") {
                (EndpointScheme::Ws, r, 80u16)
            } else if strip_prefix_ignore_ascii_case(trimmed, "https://").is_some()
                || strip_prefix_ignore_ascii_case(trimmed, "wss://").is_some()
            {
                return Err(CollectorError::Unsupported(format!(
                    "TLS CDP endpoints (`https://` / `wss://`) are not supported: `{trimmed}`"
                )));
            } else if trimmed.contains("://") {
                return Err(CollectorError::Unsupported(format!(
                    "unsupported CDP URL scheme in `{trimmed}`"
                )));
            } else {
                // host:port[/path] shorthand
                (EndpointScheme::Http, trimmed, 9222u16)
            };

        let (authority, path) = match rest.find(['/', '?']) {
            Some(idx) => {
                let (auth, tail) = rest.split_at(idx);
                let normalized_path = if tail.starts_with('/') {
                    tail.to_string()
                } else {
                    format!("/{tail}")
                };
                (auth, normalized_path)
            }
            None => (rest, "/".to_string()),
        };

        if authority.is_empty() {
            return Err(CollectorError::Connection(format!(
                "missing host in CDP endpoint `{trimmed}`"
            )));
        }
        if authority.contains('@') {
            return Err(CollectorError::Connection(format!(
                "userinfo is not permitted in CDP endpoint `{trimmed}`"
            )));
        }

        let (host, port) = parse_authority(authority, default_port)?;
        if port == 0 {
            return Err(CollectorError::Connection(format!(
                "CDP port must be non-zero in `{trimmed}`"
            )));
        }

        Ok(Self {
            scheme,
            host,
            port,
            path,
        })
    }

    /// Formats the `Host` HTTP header value (bracketing IPv6 addresses).
    #[must_use]
    pub fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Returns a copy of this endpoint with a replaced HTTP/WS path.
    #[must_use]
    pub fn with_path(&self, path: impl Into<String>) -> Self {
        let mut next = self.clone();
        let p = path.into();
        next.path = if p.starts_with('/') {
            p
        } else {
            format!("/{p}")
        };
        next
    }

    /// Returns the base `http://host:port` string.
    #[must_use]
    pub fn base_http_url(&self) -> String {
        format!("http://{}", self.host_header())
    }

    /// Returns the full URL string.
    #[must_use]
    pub fn to_url(&self) -> String {
        let prefix = match self.scheme {
            EndpointScheme::Http => "http",
            EndpointScheme::Ws => "ws",
        };
        format!("{prefix}://{}{}", self.host_header(), self.path)
    }

    /// Ensures the endpoint points to a loopback address unless `allow_remote` is true.
    pub fn ensure_loopback(&self, allow_remote: bool) -> Result<(), CollectorError> {
        if allow_remote {
            return Ok(());
        }
        if is_loopback_host(&self.host) {
            return Ok(());
        }
        Err(CollectorError::Connection(format!(
            "refused non-loopback CDP host `{}` (pass --allow-remote-cdp / allow_remote=true to opt in)",
            self.host
        )))
    }

    /// Resolves socket addresses for this endpoint and verifies that every resolved
    /// IP is loopback when `allow_remote` is false (guards against DNS/hosts spoofing).
    pub fn resolve_addrs(&self, allow_remote: bool) -> Result<Vec<SocketAddr>, CollectorError> {
        self.ensure_loopback(allow_remote)?;

        let mut addrs: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|err| {
                CollectorError::Connection(format!(
                    "failed to resolve CDP host `{}:{}`: {err}",
                    self.host, self.port
                ))
            })?
            .collect();

        if addrs.is_empty() {
            return Err(CollectorError::Connection(format!(
                "no addresses resolved for CDP host `{}:{}`",
                self.host, self.port
            )));
        }

        if !allow_remote {
            if let Some(bad) = addrs.iter().find(|addr| !addr.ip().is_loopback()) {
                return Err(CollectorError::Connection(format!(
                    "refused non-loopback resolved address `{}` for CDP host `{}`",
                    bad.ip(),
                    self.host
                )));
            }
        }

        // Prefer IPv4 loopback before IPv6 loopback so `localhost` hits 127.0.0.1 first
        // on dual-stack Windows hosts when services bind only to 127.0.0.1.
        addrs.sort_by_key(|addr| if addr.is_ipv4() { 0u8 } else { 1u8 });
        Ok(addrs)
    }
}

/// Returns `true` if `host` is a loopback hostname (`localhost`) or loopback IP
/// (`127.0.0.0/8`, `::1`).
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let clean = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.');
    if clean.eq_ignore_ascii_case("localhost") {
        return true;
    }
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Extracts `scheme://host[:port]` security origin from an HTTP/HTTPS URL,
/// stripping any embedded userinfo (`user:pass@`).
#[must_use]
pub fn extract_security_origin(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let scheme_end = trimmed.find("://")?;
    let scheme = &trimmed[..scheme_end];
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let rest = &trimmed[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if host_port.is_empty() {
        return None;
    }
    Some(format!("{}://{host_port}", scheme.to_ascii_lowercase()))
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() < prefix.len() || !s.is_char_boundary(prefix.len()) {
        return None;
    }
    let (head, tail) = s.split_at(prefix.len());
    if head.eq_ignore_ascii_case(prefix) {
        Some(tail)
    } else {
        None
    }
}

fn parse_authority(authority: &str, default_port: u16) -> Result<(String, u16), CollectorError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let close = after_open.find(']').ok_or_else(|| {
            CollectorError::Connection(format!("unclosed IPv6 bracket in `{authority}`"))
        })?;
        let host = &after_open[..close];
        if host.is_empty() {
            return Err(CollectorError::Connection(format!(
                "empty IPv6 host in `{authority}`"
            )));
        }
        let remainder = &after_open[close + 1..];
        let port = if remainder.is_empty() {
            default_port
        } else if let Some(port_str) = remainder.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| CollectorError::Connection(format!("invalid port in `{authority}`")))?
        } else {
            return Err(CollectorError::Connection(format!(
                "unexpected characters after IPv6 address in `{authority}`"
            )));
        };
        Ok((host.to_string(), port))
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err(CollectorError::Connection(format!(
                "IPv6 address must be bracketed in `{authority}`"
            )));
        }
        if host.is_empty() {
            return Err(CollectorError::Connection(format!(
                "missing host before port in `{authority}`"
            )));
        }
        let port = port_str.parse::<u16>().map_err(|_| {
            CollectorError::Connection(format!("invalid port `{port_str}` in `{authority}`"))
        })?;
        Ok((host.to_string(), port))
    } else {
        Ok((authority.to_string(), default_port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_shorthand_and_urls() {
        let p = CdpEndpoint::parse("9222").unwrap();
        assert_eq!(p.scheme, EndpointScheme::Http);
        assert_eq!(p.host, "127.0.0.1");
        assert_eq!(p.port, 9222);
        assert_eq!(p.path, "/");

        let hp = CdpEndpoint::parse("localhost:9333").unwrap();
        assert_eq!(hp.scheme, EndpointScheme::Http);
        assert_eq!(hp.host, "localhost");
        assert_eq!(hp.port, 9333);

        let v6 = CdpEndpoint::parse("[::1]:9222").unwrap();
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 9222);
        assert_eq!(v6.host_header(), "[::1]:9222");

        let ws = CdpEndpoint::parse("ws://127.0.0.1:9222/devtools/page/ABC?x=1").unwrap();
        assert_eq!(ws.scheme, EndpointScheme::Ws);
        assert_eq!(ws.path, "/devtools/page/ABC?x=1");
    }

    #[test]
    fn loopback_guard_blocks_remote_by_default() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("127.0.0.42"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("LOCALHOST."));
        assert!(!is_loopback_host("192.168.1.5"));
        assert!(!is_loopback_host("example.com"));
        assert!(!is_loopback_host("0.0.0.0"));

        let remote = CdpEndpoint::parse("http://192.168.1.10:9222").unwrap();
        assert!(remote.ensure_loopback(false).is_err());
        assert!(remote.ensure_loopback(true).is_ok());
    }

    #[test]
    fn rejects_invalid_and_tls_endpoints() {
        assert!(CdpEndpoint::parse("").is_err());
        assert!(CdpEndpoint::parse("0").is_err());
        assert!(CdpEndpoint::parse("https://127.0.0.1:9222").is_err());
        assert!(CdpEndpoint::parse("wss://127.0.0.1:9222/devtools/page/1").is_err());
        assert!(CdpEndpoint::parse("http://127.0.0.1:9222/foo\r\nbar").is_err());
        assert!(CdpEndpoint::parse("http://user:pass@127.0.0.1:9222").is_err());
    }

    #[test]
    fn extracts_security_origin() {
        assert_eq!(
            extract_security_origin("http://localhost:3000/orders?q=1"),
            Some("http://localhost:3000".to_string())
        );
        assert_eq!(
            extract_security_origin("https://app.example.com/path#hash"),
            Some("https://app.example.com".to_string())
        );
        assert_eq!(
            extract_security_origin("http://user:supersecret@localhost:3000/orders?q=1"),
            Some("http://localhost:3000".to_string())
        );
        assert_eq!(
            extract_security_origin("https://token123@app.example.com/path"),
            Some("https://app.example.com".to_string())
        );
        assert_eq!(
            extract_security_origin("http://a@b@[::1]:3000/path"),
            Some("http://[::1]:3000".to_string())
        );
        assert_eq!(
            extract_security_origin(r"http://user:pass@evil.com\@good.com/"),
            Some("http://evil.com".to_string())
        );
        assert_eq!(extract_security_origin("http://user:pass@/path"), None);
        assert_eq!(extract_security_origin("http://@"), None);
        assert_eq!(extract_security_origin("about:blank"), None);
    }

    #[test]
    fn non_ascii_endpoint_inputs_do_not_panic() {
        for input in [
            "測試xx",
            "測試x",
            "測測試",
            "🎉🎉🎉",
            "測試://127.0.0.1:9222",
            "HTTP://127.0.0.1:9222/json/list",
            "WS://127.0.0.1:9222/devtools/page/1",
        ] {
            let _ = CdpEndpoint::parse(input);
        }
        assert!(strip_prefix_ignore_ascii_case("測試xx", "ws://").is_none());
        assert!(strip_prefix_ignore_ascii_case("測測試", "http://").is_none());
        assert!(strip_prefix_ignore_ascii_case("測測試", "https://").is_none());
        assert!(strip_prefix_ignore_ascii_case("🎉🎉🎉", "wss://").is_none());
        assert_eq!(
            strip_prefix_ignore_ascii_case("HTTP://127.0.0.1:9222", "http://"),
            Some("127.0.0.1:9222")
        );
    }
}
