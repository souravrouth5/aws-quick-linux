//! Gateway cell-host discovery, ported from `cellUrl.js`: `GET
//! {tenantUrl}/v1/discovery` with the SNCS bearer token returns
//! `{cell, cellHost}`; successful results are cached for 60 minutes keyed
//! by `tenantUrl|accountId`. Failures throw and are never cached.

use serde_json::Value;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const CELL_HOST_TTL: Duration = Duration::from_secs(60 * 60);
pub const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
struct Entry {
    key: String,
    host: String,
    expires_at: Instant,
}

#[derive(Debug, Clone, Default)]
pub struct DiscoveryCache {
    entry: Arc<Mutex<Option<Entry>>>,
}

fn cache_key(tenant_url: &str, account_id: Option<&str>) -> String {
    format!("{tenant_url}|{}", account_id.unwrap_or(""))
}

/// True for the providers on the Gateway transport (mirrors
/// `isGatewayTransport` in `providerAxes.js`).
pub fn is_gateway_provider(provider: Option<&str>) -> bool {
    matches!(provider, Some("gateway") | Some("social_gateway"))
}

/// Parse a `/v1/discovery` response body; requires a non-empty `cellHost`.
pub fn parse_cell_host(body: &Value) -> Result<String, String> {
    match body.get("cellHost").and_then(|v| v.as_str()) {
        Some(h) if !h.is_empty() => Ok(h.to_string()),
        _ => Err("cell discovery returned no cellHost".into()),
    }
}

fn fetch_uncached(tenant_url: &str, jwt: &str) -> Result<String, String> {
    let url = format!("{tenant_url}/v1/discovery");
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(DISCOVERY_TIMEOUT.min(Duration::from_secs(5)))
        .timeout_read(DISCOVERY_TIMEOUT)
        .timeout_write(DISCOVERY_TIMEOUT)
        .tls_config(crate::ws::tls_client_config())
        .build();
    let resp = agent
        .get(&url)
        .set("Authorization", &format!("Bearer {jwt}"))
        .set("x-amzn-qs-internal-trace-id", &crate::util::random_uuid_v4())
        .call();
    match resp {
        Ok(r) => {
            let body: Value = r.into_json().map_err(|e| format!("cell discovery failed: {e}"))?;
            parse_cell_host(&body)
        }
        Err(ureq::Error::Status(code, _)) => Err(format!("cell discovery failed: http {code}")),
        Err(e) => Err(format!("cell discovery failed: {e}")),
    }
}

impl DiscoveryCache {
    /// Fetch (or return a cached) Gateway cell host. `tenant_url`/`jwt` come
    /// from the SNCS session; `fresh` busts the cache first, as the renderer
    /// does when reconnecting after a failed dial.
    pub fn fetch(
        &self,
        tenant_url: &str,
        jwt: &str,
        account_id: Option<&str>,
        fresh: bool,
    ) -> Result<String, String> {
        if tenant_url.is_empty() || jwt.is_empty() {
            return Err("cell discovery requires a gateway session".into());
        }
        let key = cache_key(tenant_url, account_id);
        if fresh {
            if let Ok(mut g) = self.entry.lock() {
                *g = None;
            }
        } else if let Ok(g) = self.entry.lock() {
            if let Some(e) = g.as_ref() {
                if e.key == key && Instant::now() < e.expires_at {
                    return Ok(e.host.clone());
                }
            }
        }
        let host = fetch_uncached(tenant_url, jwt)?;
        if let Ok(mut g) = self.entry.lock() {
            *g = Some(Entry { key, host: host.clone(), expires_at: Instant::now() + CELL_HOST_TTL });
        }
        Ok(host)
    }

    /// Last discovered host for this tenant/account, even past the TTL (or
    /// `None`), mirroring `lastDiscoveredCellHost`.
    pub fn last_host(&self, tenant_url: &str, account_id: Option<&str>) -> Option<String> {
        let key = cache_key(tenant_url, account_id);
        self.entry
            .lock()
            .ok()
            .and_then(|g| g.as_ref().filter(|e| e.key == key).map(|e| e.host.clone()))
    }
}

/// Convenience: validate the provider gate then fetch via the shared cache.
pub fn fetch_for_session(
    cache: &DiscoveryCache,
    provider: Option<&str>,
    tenant_url: &str,
    jwt: &str,
    account_id: Option<&str>,
    fresh: bool,
) -> Result<String, String> {
    if !is_gateway_provider(provider) || tenant_url.is_empty() || jwt.is_empty() {
        return Err("cell discovery requires a gateway session".into());
    }
    cache.fetch(tenant_url, jwt, account_id, fresh)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn mock_server() -> (String, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let t = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&buf);
                h.fetch_add(1, Ordering::SeqCst);
                assert!(req.starts_with("GET /v1/discovery HTTP/1.1"));
                assert!(req.contains("Authorization: Bearer jwt-token"));
                assert!(req.to_lowercase().contains("x-amzn-qs-internal-trace-id:"));
                let body = r#"{"cell":"c1","cellHost":"c1.example.com"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });
        (format!("http://{addr}"), hits, t)
    }

    #[test]
    fn parses_and_caches_discovery_result() {
        let (base, hits, _t) = mock_server();
        let cache = DiscoveryCache::default();
        let host = cache.fetch(&base, "jwt-token", Some("111122223333"), false).unwrap();
        assert_eq!(host, "c1.example.com");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Cached by tenant|account.
        assert_eq!(cache.fetch(&base, "jwt-token", Some("111122223333"), false).unwrap(), "c1.example.com");
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        // Different account key re-fetches.
        assert_eq!(cache.fetch(&base, "jwt-token", Some("other"), false).unwrap(), "c1.example.com");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        // fresh busts.
        assert_eq!(cache.fetch(&base, "jwt-token", Some("other"), true).unwrap(), "c1.example.com");
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        assert_eq!(cache.last_host(&base, Some("other")).as_deref(), Some("c1.example.com"));
        assert_eq!(cache.last_host("http://other", Some("other")), None);
    }

    #[test]
    fn parse_and_provider_gate() {
        assert_eq!(parse_cell_host(&serde_json::json!({"cellHost": "h.example"})).unwrap(), "h.example");
        assert!(parse_cell_host(&serde_json::json!({"cellHost": ""})).is_err());
        assert!(parse_cell_host(&serde_json::json!({})).is_err());
        assert!(is_gateway_provider(Some("gateway")));
        assert!(is_gateway_provider(Some("social_gateway")));
        assert!(!is_gateway_provider(Some("enterprise")));
        assert!(!is_gateway_provider(Some("social")));
        assert!(!is_gateway_provider(None));
        let cache = DiscoveryCache::default();
        let err = fetch_for_session(&cache, Some("enterprise"), "https://t", "j", None, false).unwrap_err();
        assert_eq!(err, "cell discovery requires a gateway session");
    }

    #[test]
    fn http_error_is_reported_and_not_cached() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        });
        let cache = DiscoveryCache::default();
        let base = format!("http://{addr}");
        let err = cache.fetch(&base, "jwt", None, false).unwrap_err();
        assert_eq!(err, "cell discovery failed: http 403");
        assert_eq!(cache.last_host(&base, None), None);
        t.join().unwrap();
    }
}
