//! SNCS session client: `GET {outpost}/auth/sncs-session` with the instance
//! token, mirroring `fetchSncsSession` in `nook-auth.js`. Success is mapped
//! to exactly the camelCase shape the renderer receives from `get-sncs-jwt`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SncsSession {
    pub jwt: String,
    pub actor_arn: Option<String>,
    pub ws_host: Option<String>,
    pub tenant_url: String,
    pub embed_host: String,
    pub surface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub ws_replay_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usable_until: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_account_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SncsError {
    /// Terminal: no usable session (sign out / show login).
    SessionExpired,
    NoSession,
    /// Transient: outpost unreachable or refresh failed; retry, stay signed in.
    RefreshUnavailable(String),
}

impl SncsError {
    /// JSON shape returned to the renderer, as in the official main process.
    pub fn to_json_value(&self) -> serde_json::Value {
        match self {
            SncsError::SessionExpired => serde_json::json!({"error": "session_expired"}),
            SncsError::NoSession => serde_json::json!({"error": "no_session"}),
            SncsError::RefreshUnavailable(d) => {
                serde_json::json!({"error": "refresh_unavailable", "detail": d})
            }
        }
    }
    pub fn is_transient(&self) -> bool {
        matches!(self, SncsError::RefreshUnavailable(_))
    }
}

/// Map a parsed outpost 200 body to a session. Pure — unit-tested.
pub fn session_from_body(body: &serde_json::Value, surface: &str) -> Option<SncsSession> {
    let ws_host = body.get("ws_host").and_then(|v| v.as_str()).map(str::to_string);
    let tenant_url = body
        .get("tenant_url")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| ws_host.as_ref().map(|h| format!("https://{h}")))
        .unwrap_or_default();
    let has_account_link = body.get("region").and_then(|v| v.as_str()).is_some()
        && body.get("account_name").and_then(|v| v.as_str()).is_some()
        && body.get("console_account_url").and_then(|v| v.as_str()).is_some();
    Some(SncsSession {
        jwt: body.get("id_token").and_then(|v| v.as_str())?.to_string(),
        actor_arn: body.get("actor_arn").and_then(|v| v.as_str()).map(str::to_string),
        ws_host,
        tenant_url,
        embed_host: body.get("embed_host").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        surface: surface.to_string(),
        ws_path: body.get("ws_path").and_then(|v| v.as_str()).map(str::to_string),
        ws_replay_enabled: body.get("ws_replay_enabled").and_then(|v| v.as_bool()).unwrap_or(false),
        provider: body.get("provider").and_then(|v| v.as_str()).map(str::to_string),
        account_id: body.get("aws_account_id").and_then(|v| v.as_str()).map(str::to_string),
        region: body.get("region").and_then(|v| v.as_str()).map(str::to_string),
        usable_until: body.get("usable_until").and_then(|v| v.as_f64()).filter(|n| *n > 0.0),
        account_name: has_account_link.then(|| body["account_name"].as_str().unwrap().to_string()),
        console_account_url: has_account_link
            .then(|| body["console_account_url"].as_str().unwrap().to_string()),
    })
}

/// Which surface string to report. The official build only sends the
/// Windows/macOS desktop strings, and the AIDP chat WebSocket handshake is
/// rejected with `401 Unauthorized: Unsupported surface type` for anything
/// else, so the Linux shell reports the Windows surface of the helper it
/// supervises (documented deviation: no native Linux surface exists).
pub fn surface() -> &'static str {
    "QUICK_WORK_DESKTOP_WINDOWS"
}

pub fn fetch(outpost_url: &str, instance_token: &str) -> Result<SncsSession, SncsError> {
    if instance_token.is_empty() {
        return Err(SncsError::NoSession);
    }
    let url = format!("{}/auth/sncs-session", outpost_url.trim_end_matches('/'));
    let resp = ureq::get(&url).set("Authorization", &format!("Bearer {instance_token}")).call();
    match resp {
        Ok(r) => {
            let body: serde_json::Value = r.into_json().map_err(|_| SncsError::NoSession)?;
            session_from_body(&body, surface()).ok_or(SncsError::RefreshUnavailable("bad body".into()))
        }
        Err(ureq::Error::Status(401, r)) => {
            let body: serde_json::Value = r.into_json().unwrap_or(serde_json::json!({}));
            match body.get("error").and_then(|v| v.as_str()) {
                Some("session_expired") => Err(SncsError::SessionExpired),
                Some("refresh_unavailable") => Err(SncsError::RefreshUnavailable("401 refresh_unavailable".into())),
                _ => Err(SncsError::NoSession),
            }
        }
        Err(ureq::Error::Status(code, _)) => Err(SncsError::NoSession.with_detail(code)),
        // Transport reject (cold start / outpost down): transient, per official code.
        Err(e) => Err(SncsError::RefreshUnavailable(e.to_string())),
    }
}

impl SncsError {
    fn with_detail(self, code: u16) -> Self {
        match self {
            SncsError::NoSession => SncsError::RefreshUnavailable(format!("http {code}")),
            other => other,
        }
    }
}

/// JWT `exp` claim in ms, if the token is a JWT. Mirrors `jwtExpiryMs`.
pub fn jwt_expiry_ms(token: &str) -> Option<i64> {
    let mut parts = token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    if parts.next().is_none() {
        return None;
    }
    let decoded = base64url_decode(payload)?;
    let v: serde_json::Value = serde_json::from_slice(&decoded).ok()?;
    v.get("exp").and_then(|x| x.as_i64()).map(|s| s * 1000)
}

fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut v: Vec<u8> = Vec::new();
    let mut acc: u32 = 0;
    let mut nbits = 0;
    for &b in s.as_bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        acc = (acc << 6) | val as u32;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            v.push((acc >> nbits) as u8);
        }
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maps_body_like_official() {
        let body = serde_json::json!({
            "id_token":"jwt.here.sig","actor_arn":"arn:x","ws_host":"h.example.com",
            "ws_path":"/chat","provider":"enterprise","aws_account_id":"111122223333",
            "embed_host":"embed.example.com","ws_replay_enabled":true,"usable_until":999.5
        });
        let s = session_from_body(&body, surface()).unwrap();
        assert_eq!(s.jwt, "jwt.here.sig");
        assert_eq!(s.tenant_url, "https://h.example.com"); // reconstructed
        assert_eq!(s.account_name, None); // no account-link fields
        assert_eq!(s.usable_until, Some(999.5));
    }
    #[test]
    fn account_link_fields_kept() {
        let body = serde_json::json!({
            "id_token":"t","region":"us-east-1","account_name":"Acme",
            "console_account_url":"https://console.example.com","tenant_url":"https://t.example.com"
        });
        let s = session_from_body(&body, surface()).unwrap();
        assert_eq!(s.account_name.as_deref(), Some("Acme"));
        assert_eq!(s.tenant_url, "https://t.example.com");
    }
    #[test]
    fn jwt_expiry() {
        // {"alg":"none"} . {"exp":1700000000} . sig  (base64url)
        assert_eq!(jwt_expiry_ms("eyJhbGciOiJub25lIn0.eyJleHAiOjE3MDAwMDAwMDB9.sig"), Some(1_700_000_000_000));
        assert_eq!(jwt_expiry_ms("not-a-jwt"), None);
    }
    #[test]
    fn empty_token_is_no_session() {
        assert_eq!(fetch("http://127.0.0.1:9", ""), Err(SncsError::NoSession));
    }
}
