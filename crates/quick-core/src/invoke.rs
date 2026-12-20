//! `nook-invoke-agent`: main-process AgentCore/DataPlane HTTP relay, ported
//! from `nook-auth.js` (`invokeAgentApiRequest`, `buildInvokeAgentEnvelope`,
//! `gatewayInvokeBody`, `unwrapInvokeAgentResponse`) plus the renderer-facing
//! attestation-route guard from `mcpAttestationGuard.js`.
//!
//! The renderer sends an `api_request` JSON string; the reply is the
//! `api_response` shape it would have parsed from a normal HTTP response:
//! `{success: true, status, data: JSON.stringify({type:'api_response', ...})}`
//! or `{success: false, error, detail?}`.
//!
//! Two transports, mirroring the provider axes:
//! - Gateway providers (`gateway`, `social_gateway`): `POST
//!   {tenantUrl}/accounts/{accountId}/invocations/rpc?innerPath=...&_method=...`
//!   with the SNCS bearer token.
//! - AIDP providers (`enterprise`, `social`, ...): `POST
//!   {tenantUrl}/integration/quick-work/qbs-event` with an `invokeAgent`
//!   envelope.

use crate::discovery::is_gateway_provider;
use crate::sncs::{SncsError, SncsSession};
use serde_json::{json, Map, Value};
use std::time::Duration;

/// Query flag marking an in-app render upload part (dropped from the
/// forwarded query and used to decide the body encoding).
pub const RENDER_PART_PARAM: &str = "qwRenderPart";

const INVOKE_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApiRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: Map<String, Value>,
    pub body: Option<Value>,
    pub body_encoding: Option<String>,
}

impl ApiRequest {
    /// Parse the `api_request` JSON that `cloudFetch` builds in the renderer.
    pub fn from_json_str(text: &str) -> Result<ApiRequest, String> {
        let v: Value = serde_json::from_str(text).map_err(|e| format!("bad api_request: {e}"))?;
        let obj = v.as_object().ok_or("bad api_request: not an object")?;
        Ok(ApiRequest {
            method: obj.get("method").and_then(Value::as_str).unwrap_or("GET").to_string(),
            path: obj.get("path").and_then(Value::as_str).unwrap_or("").to_string(),
            query: obj.get("query").and_then(Value::as_str).unwrap_or("").to_string(),
            headers: obj.get("headers").and_then(Value::as_object).cloned().unwrap_or_default(),
            body: obj.get("body").cloned().filter(|b| !b.is_null()),
            body_encoding: obj.get("body_encoding").and_then(Value::as_str).map(str::to_string),
        })
    }

    /// `apiRequest.headers?.['x-amzn-qs-internal-trace-id']`.
    pub fn trace_id(&self) -> Option<&str> {
        self.headers.get("x-amzn-qs-internal-trace-id").and_then(Value::as_str)
    }
}

/// `gatewayInvokeBody`: the POST body for the Gateway RPC endpoint.
pub fn gateway_invoke_body(body: Option<&Value>, headers: Option<&Map<String, Value>>, render_part: bool) -> String {
    let Some(Value::String(body)) = body else {
        return "{}".into();
    };
    let content_type = headers
        .and_then(|h| {
            h.iter()
                .find(|(k, _)| k.to_lowercase() == "content-type")
                .and_then(|(_, v)| v.as_str())
        })
        .unwrap_or("")
        .to_lowercase();
    if render_part || content_type.starts_with("text/") || content_type.starts_with("application/octet-stream") {
        // A string body under these types is the file's raw content: wrap it in
        // a JSON string so SNCS hands the runtime the exact characters.
        return serde_json::to_string(body).unwrap_or_else(|_| "{}".into());
    }
    if body.is_empty() {
        "{}".into()
    } else {
        body.clone()
    }
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    let q = query.strip_prefix('?').unwrap_or(query);
    url::form_urlencoded::parse(q.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

/// `URLSearchParams.set`: replace the first occurrence, drop later ones,
/// append when absent.
fn set_param(params: &mut Vec<(String, String)>, key: &str, value: &str) {
    let mut seen = false;
    let mut i = 0;
    while i < params.len() {
        if params[i].0 == key {
            if seen {
                params.remove(i);
            } else {
                params[i].1 = value.to_string();
                seen = true;
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    if !seen {
        params.push((key.to_string(), value.to_string()));
    }
}

fn delete_param(params: &mut Vec<(String, String)>, key: &str) {
    params.retain(|(k, _)| k != key);
}

/// Split a query into (params without `qwRenderPart`, whether it was "1").
fn query_without_render_part(query: &str) -> (Vec<(String, String)>, bool) {
    let mut out = Vec::new();
    let mut render_part = false;
    for (k, v) in parse_query(query) {
        if k == RENDER_PART_PARAM {
            render_part = v == "1";
        } else {
            out.push((k, v));
        }
    }
    (out, render_part)
}

fn serialize_params(params: &[(String, String)]) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        ser.append_pair(k, v);
    }
    ser.finish()
}

/// Build the Gateway RPC URL exactly as `invokeAgentApiRequest` does.
#[allow(clippy::too_many_arguments)]
pub fn gateway_invoke_url(
    session: &SncsSession,
    req: &ApiRequest,
    runtime_arn: &str,
    working_session_id: &str,
    outpost_id: &str,
    agent_id: Option<&str>,
) -> Result<String, InvokeError> {
    let account_id = session.account_id.as_deref().filter(|a| !a.is_empty()).ok_or_else(|| InvokeError::code("no_account_id"))?;
    let method = req.method.to_uppercase();
    let inner_path = req.path.trim_start_matches('/');
    let (mut params, _render_part) = query_without_render_part(&req.query);
    // Control params go last so caller-supplied values cannot override them.
    set_param(&mut params, "innerPath", inner_path);
    set_param(&mut params, "_method", &method);
    if !runtime_arn.is_empty() {
        set_param(&mut params, "agentRuntimeArnOverride", runtime_arn);
    }
    if !working_session_id.is_empty() {
        set_param(&mut params, "workingSessionId", working_session_id);
    }
    if !outpost_id.is_empty() {
        set_param(&mut params, "outpostId", outpost_id);
    }
    delete_param(&mut params, "agentId");
    if let Some(agent_id) = agent_id.filter(|a| !a.is_empty()) {
        set_param(&mut params, "agentId", agent_id);
    }
    Ok(format!(
        "{}/accounts/{}/invocations/rpc?{}",
        session.tenant_url,
        account_id,
        serialize_params(&params)
    ))
}

/// `buildInvokeAgentEnvelope`: the DataPlane qbs-event body.
pub fn build_invoke_agent_envelope(
    req: &ApiRequest,
    runtime_arn: &str,
    working_session_id: &str,
    outpost_id: &str,
    agent_id: Option<&str>,
) -> Value {
    let mut query_params = Map::new();
    for (k, v) in parse_query(&req.query) {
        query_params.insert(k, Value::String(v));
    }
    query_params.insert("_method".into(), Value::String(req.method.to_uppercase()));
    let body = match &req.body {
        None => json!({}),
        Some(Value::String(s)) if s.is_empty() => json!({}),
        Some(Value::String(s)) => {
            if req.body_encoding.as_deref() == Some("base64") {
                Value::String(s.clone())
            } else {
                serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.clone()))
            }
        }
        Some(other) => other.clone(),
    };
    let mut invoke = Map::new();
    invoke.insert("path".into(), Value::String(req.path.trim_start_matches('/').to_string()));
    invoke.insert("queryParams".into(), Value::Object(query_params));
    invoke.insert("body".into(), body);
    if !runtime_arn.is_empty() {
        invoke.insert("agentRuntimeArnOverride".into(), Value::String(runtime_arn.to_string()));
    }
    if !working_session_id.is_empty() {
        invoke.insert("workingSessionId".into(), Value::String(working_session_id.to_string()));
    }
    if !outpost_id.is_empty() {
        invoke.insert("outpostId".into(), Value::String(outpost_id.to_string()));
    }
    if let Some(agent_id) = agent_id.filter(|a| !a.is_empty()) {
        invoke.insert("agentId".into(), Value::String(agent_id.to_string()));
    }
    json!({"eventType": "invokeAgent", "eventBody": {"invokeAgent": Value::Object(invoke)}})
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApiResponse {
    pub status: u16,
    pub headers: Value,
    pub body: String,
    pub body_encoding: String,
}

impl ApiResponse {
    /// The `data` string the renderer's `parseApiResponse` consumes.
    pub fn to_bridge_data(&self) -> String {
        serde_json::to_string(&json!({
            "type": "api_response",
            "status": self.status,
            "headers": self.headers,
            "body": self.body,
            "body_encoding": self.body_encoding,
        }))
        .unwrap_or_else(|_| "{}".into())
    }
}

fn json_stringify(v: &Value) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "null".into())
}

/// `unwrapInvokeAgentResponse`: peel the DataPlane envelopes and normalize.
pub fn unwrap_invoke_agent_response(raw: &str) -> ApiResponse {
    let fallback = ApiResponse {
        status: 502,
        headers: json!({}),
        body: raw.to_string(),
        body_encoding: "json".into(),
    };
    let Ok(mut data) = serde_json::from_str::<Value>(raw) else {
        return fallback;
    };
    if data.is_object() {
        if let Some(inner) = data.get("eventResponse").and_then(|e| e.get("invokeAgentResponse")) {
            if !inner.is_null() {
                data = inner.clone();
            }
        }
    }
    if let Value::String(s) = &data {
        if let Ok(parsed) = serde_json::from_str::<Value>(s) {
            data = parsed;
        }
    }
    if data.get("type").and_then(Value::as_str) == Some("api_response") {
        let status = data.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
        let headers = match data.get("headers") {
            Some(h) if !h.is_null() => h.clone(),
            _ => json!({}),
        };
        let body = match data.get("body") {
            Some(Value::String(s)) => s.clone(),
            Some(other) => json_stringify(other),
            None => json_stringify(&Value::String(String::new())),
        };
        let body_encoding = data.get("body_encoding").and_then(Value::as_str).unwrap_or("json").to_string();
        return ApiResponse { status, headers, body, body_encoding };
    }
    ApiResponse {
        status: 200,
        headers: json!({"content-type": "application/json"}),
        body: match &data {
            Value::String(s) => s.clone(),
            other => json_stringify(other),
        },
        body_encoding: "json".into(),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct InvokeError {
    pub code: String,
    pub detail: Option<String>,
}

impl InvokeError {
    pub fn code(code: &str) -> InvokeError {
        InvokeError { code: code.to_string(), detail: None }
    }
    pub fn with_detail(code: impl Into<String>, detail: impl Into<String>) -> InvokeError {
        let detail = detail.into();
        InvokeError {
            code: code.into(),
            detail: (!detail.is_empty()).then(|| truncate_chars(&detail, 200)),
        }
    }
    pub fn from_sncs(e: &SncsError) -> InvokeError {
        let v = e.to_json_value();
        InvokeError {
            code: v.get("error").and_then(Value::as_str).unwrap_or("no_session").to_string(),
            detail: v.get("detail").and_then(Value::as_str).map(str::to_string),
        }
    }
    pub fn to_json_value(&self) -> Value {
        let mut obj = json!({"success": false, "error": self.code});
        if let Some(d) = &self.detail {
            obj["detail"] = json!(d);
        }
        obj
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Attestation-route guard, normalized exactly like the cell routes paths.
pub fn is_attestation_route(raw_path: &str) -> bool {
    let mut p = raw_path.to_string();
    if let Some(q) = p.find('?') {
        p.truncate(q);
    }
    if let Some(decoded) = percent_decode(&p) {
        p = decoded;
    }
    let mut parts: Vec<String> = Vec::new();
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
            continue;
        }
        parts.push(seg.to_lowercase());
    }
    parts.join("/") == "api/mcp/attestation-key"
}

/// `decodeURIComponent`-style decoding: all `%XX` escapes, `+` left alone.
/// Returns `None` on malformed escapes or invalid UTF-8 (JS throws; the guard
/// then keeps the raw string).
fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = *bytes.get(i + 1)?;
            let lo = *bytes.get(i + 2)?;
            let h = (hi as char).to_digit(16)?;
            let l = (lo as char).to_digit(16)?;
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(CONNECT_TIMEOUT)
        .timeout_read(INVOKE_TIMEOUT)
        .timeout_write(INVOKE_TIMEOUT)
        .tls_config(crate::ws::tls_client_config())
        .build()
}

fn post_json(url: &str, jwt: &str, trace_id: Option<&str>, body: &str, error_code_prefix: &str) -> Result<ApiResponse, InvokeError> {
    let mut req = agent()
        .post(url)
        .set("Content-Type", "application/json")
        .set("Authorization", &format!("Bearer {jwt}"));
    if let Some(trace) = trace_id.filter(|t| !t.is_empty()) {
        req = req.set("x-amzn-qs-internal-trace-id", trace);
    }
    match req.send_string(body) {
        Ok(resp) => {
            let text = resp.into_string().unwrap_or_default();
            Ok(unwrap_invoke_agent_response(&text))
        }
        Err(ureq::Error::Status(status, resp)) => {
            let text = resp.into_string().unwrap_or_default();
            Err(InvokeError::with_detail(format!("{error_code_prefix} {status}"), text))
        }
        Err(e) => Err(InvokeError::code(&e.to_string())),
    }
}

/// The whole `invokeAgentApiRequest` flow for one api_request, with the
/// transport chosen from the SNCS provider.
pub fn invoke_agent(
    session: &SncsSession,
    req: &ApiRequest,
    runtime_arn: &str,
    agent_id: Option<&str>,
    working_session_id: &str,
    outpost_id: &str,
) -> Result<ApiResponse, InvokeError> {
    if is_attestation_route(&req.path) {
        return Err(InvokeError::code("forbidden_path"));
    }
    if session.tenant_url.is_empty() {
        return Err(InvokeError::code("no_tenant_url"));
    }
    if is_gateway_provider(session.provider.as_deref()) {
        let url = gateway_invoke_url(session, req, runtime_arn, working_session_id, outpost_id, agent_id)?;
        let (_params, render_part) = query_without_render_part(&req.query);
        let body = gateway_invoke_body(req.body.as_ref(), Some(&req.headers), render_part);
        post_json(&url, &session.jwt, req.trace_id(), &body, "gateway-invoke")
    } else {
        let envelope = build_invoke_agent_envelope(req, runtime_arn, working_session_id, outpost_id, agent_id);
        let url = format!("{}/integration/quick-work/qbs-event", session.tenant_url);
        let body = serde_json::to_string(&envelope).unwrap_or_else(|_| "{}".into());
        post_json(&url, &session.jwt, req.trace_id(), &body, "qbs-event")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(provider: &str) -> SncsSession {
        SncsSession {
            jwt: "jwt-1".into(),
            actor_arn: None,
            ws_host: Some("h.example".into()),
            tenant_url: "https://tenant.example".into(),
            embed_host: String::new(),
            surface: "QUICK_WORK_DESKTOP_WINDOWS".into(),
            ws_path: None,
            ws_replay_enabled: false,
            provider: Some(provider.into()),
            account_id: Some("111122223333".into()),
            region: None,
            usable_until: None,
            account_name: None,
            console_account_url: None,
        }
    }

    fn api_request(method: &str, path: &str, query: &str, body: Option<Value>) -> ApiRequest {
        ApiRequest {
            method: method.into(),
            path: path.into(),
            query: query.into(),
            headers: Map::new(),
            body,
            body_encoding: Some("json".into()),
        }
    }

    #[test]
    fn parses_renderer_api_request() {
        let req = ApiRequest::from_json_str(
            r#"{"type":"api_request","id":"api_1","method":"GET","path":"/api/memory/settings","query":"?appVersion=1.2.4760","headers":{"x-amzn-qs-internal-trace-id":"t-1"},"body_encoding":"json"}"#,
        )
        .unwrap();
        assert_eq!(req.method, "GET");
        assert_eq!(req.path, "/api/memory/settings");
        assert_eq!(req.query, "?appVersion=1.2.4760");
        assert_eq!(req.trace_id(), Some("t-1"));
        assert_eq!(req.body, None);
        assert!(ApiRequest::from_json_str("not json").is_err());
    }

    #[test]
    fn gateway_url_orders_control_params_last() {
        let s = session("gateway");
        let mut req = api_request("get", "/api/memory/settings", "?appVersion=1.2.4760&_method=DELETE&agentId=spoof", None);
        req.query = "?appVersion=1.2.4760&_method=DELETE&agentId=spoof&innerPath=evil&qwRenderPart=1".into();
        let url = gateway_invoke_url(&s, &req, "arn:aws:runtime", "ws-1", "dsk0", Some("agent-9")).unwrap();
        assert_eq!(
            url,
            "https://tenant.example/accounts/111122223333/invocations/rpc?appVersion=1.2.4760&_method=GET&innerPath=api%2Fmemory%2Fsettings&agentRuntimeArnOverride=arn%3Aaws%3Aruntime&workingSessionId=ws-1&outpostId=dsk0&agentId=agent-9"
        );
        // No account id → the official 'no_account_id' error.
        let mut no_acct = s.clone();
        no_acct.account_id = None;
        assert_eq!(
            gateway_invoke_url(&no_acct, &req, "", "", "", None).unwrap_err().code,
            "no_account_id"
        );
    }

    #[test]
    fn envelope_matches_official_shape() {
        let req = ApiRequest::from_json_str(
            r#"{"method":"POST","path":"/api/ws-rpc","query":"?appVersion=1.2.4760","headers":{},"body":"{\"type\":\"update_settings\"}","body_encoding":"json"}"#,
        )
        .unwrap();
        let env = build_invoke_agent_envelope(&req, "", "ws-1", "", None);
        assert_eq!(env["eventType"], "invokeAgent");
        let inv = &env["eventBody"]["invokeAgent"];
        assert_eq!(inv["path"], "api/ws-rpc");
        assert_eq!(inv["queryParams"]["appVersion"], "1.2.4760");
        assert_eq!(inv["queryParams"]["_method"], "POST");
        assert_eq!(inv["body"], json!({"type": "update_settings"}));
        assert_eq!(inv["workingSessionId"], "ws-1");
        assert!(inv.get("agentRuntimeArnOverride").is_none());
        assert!(inv.get("agentId").is_none());
        // Non-JSON body stays a string; empty body is {}.
        let req = api_request("GET", "/x", "", Some(json!("raw text")));
        let env = build_invoke_agent_envelope(&req, "", "", "", None);
        assert_eq!(env["eventBody"]["invokeAgent"]["body"], json!("raw text"));
        let req = api_request("GET", "/x", "", Some(json!("")));
        assert_eq!(build_invoke_agent_envelope(&req, "", "", "", None)["eventBody"]["invokeAgent"]["body"], json!({}));
    }

    #[test]
    fn gateway_body_rules() {
        let mut headers = Map::new();
        // Plain JSON body passes through untouched.
        assert_eq!(
            gateway_invoke_body(Some(&json!(r#"{"a":1}"#)), Some(&headers), false),
            r#"{"a":1}"#
        );
        // Empty JSON body becomes {}.
        assert_eq!(gateway_invoke_body(Some(&json!("")), Some(&headers), false), "{}");
        // Non-string bodies become {}.
        assert_eq!(gateway_invoke_body(Some(&json!({"a": 1})), Some(&headers), false), "{}");
        // Text/plain and octet-stream bodies are JSON-string-encoded.
        headers.insert("Content-Type".into(), json!("text/plain"));
        assert_eq!(gateway_invoke_body(Some(&json!("hello")), Some(&headers), false), "\"hello\"");
        headers.insert("content-type".into(), json!("application/octet-stream"));
        assert_eq!(gateway_invoke_body(Some(&json!("aGVsbG8=")), Some(&headers), false), "\"aGVsbG8=\"");
        // qwRenderPart forces the same wrapping regardless of content type.
        headers.insert("content-type".into(), json!("application/json"));
        assert_eq!(gateway_invoke_body(Some(&json!("part")), Some(&headers), true), "\"part\"");
    }

    #[test]
    fn unwraps_nested_and_plain_responses() {
        // Nested string envelope: eventResponse.invokeAgentResponse → string.
        let raw = json!({"eventResponse": {"invokeAgentResponse": "{\"type\":\"api_response\",\"status\":201,\"headers\":{\"x\":\"y\"},\"body\":\"ok\",\"body_encoding\":\"json\"}"}}).to_string();
        let r = unwrap_invoke_agent_response(&raw);
        assert_eq!(r, ApiResponse { status: 201, headers: json!({"x": "y"}), body: "ok".into(), body_encoding: "json".into() });
        // api_response with a non-string body is stringified.
        let raw = json!({"type":"api_response","status":200,"body":{"a":1}}).to_string();
        let r = unwrap_invoke_agent_response(&raw);
        assert_eq!(r.body, "{\"a\":1}");
        assert_eq!(r.headers, json!({}));
        assert_eq!(r.body_encoding, "json");
        // No envelope → 200 JSON body.
        let r = unwrap_invoke_agent_response("{\"hello\":\"world\"}");
        assert_eq!(r.status, 200);
        assert_eq!(r.headers, json!({"content-type": "application/json"}));
        assert_eq!(r.body, "{\"hello\":\"world\"}");
        // Invalid JSON → 502 with the raw body.
        let r = unwrap_invoke_agent_response("<html>bad gateway</html>");
        assert_eq!(r.status, 502);
        assert_eq!(r.body, "<html>bad gateway</html>");
        assert_eq!(r.headers, json!({}));
        // The bridge data string parse round-trips.
        let v: Value = serde_json::from_str(&r.to_bridge_data()).unwrap();
        assert_eq!(v["type"], "api_response");
        assert_eq!(v["status"], 502);
    }

    fn mock_once(status_line: &'static str, response_body: &'static str) -> (String, std::sync::mpsc::Receiver<String>, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::mpsc;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let cl = head
                .lines()
                .find_map(|l| {
                    let lower = l.to_lowercase();
                    lower.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap())
                })
                .unwrap_or(0);
            while buf.len() < head_end + cl {
                let n = s.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = String::from_utf8_lossy(&buf[head_end..head_end + cl]).to_string();
            tx.send(format!("{head}\n{body}")).unwrap();
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                response_body.len(),
                response_body
            );
            s.write_all(resp.as_bytes()).unwrap();
        });
        (format!("http://{addr}"), rx, handle)
    }

    #[test]
    fn gateway_invoke_posts_rpc_and_unwraps() {
        let (base, rx, server) = mock_once(
            "HTTP/1.1 200 OK",
            r#"{"eventResponse":{"invokeAgentResponse":"{\"type\":\"api_response\",\"status\":200,\"headers\":{\"content-type\":\"application/json\"},\"body\":\"{\\\"ok\\\":true}\"}"}}"#,
        );
        let mut s = session("gateway");
        s.tenant_url = base;
        let mut req = api_request("POST", "/api/ws-rpc", "?appVersion=1.2.4760", Some(json!("{\"type\":\"x\"}")));
        req.headers.insert("x-amzn-qs-internal-trace-id".into(), json!("trace-1"));
        req.headers.insert("content-type".into(), json!("application/json"));
        let resp = invoke_agent(&s, &req, "", None, "ws-1", "dsk0").unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, r#"{"ok":true}"#);
        let seen = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(seen.starts_with("POST /accounts/111122223333/invocations/rpc?"), "{seen}");
        assert!(seen.contains("innerPath=api%2Fws-rpc"));
        assert!(seen.contains("_method=POST"));
        assert!(seen.contains("workingSessionId=ws-1"));
        assert!(seen.contains("outpostId=dsk0"));
        assert!(seen.to_lowercase().contains("authorization: bearer jwt-1"));
        assert!(seen.to_lowercase().contains("x-amzn-qs-internal-trace-id: trace-1"));
        assert!(seen.ends_with(r#"{"type":"x"}"#), "{seen}");
        server.join().unwrap();
    }

    #[test]
    fn aidp_invoke_posts_qbs_event_envelope() {
        let (base, rx, server) = mock_once(
            "HTTP/1.1 200 OK",
            r#"{"type":"api_response","status":204,"headers":{},"body":""}"#,
        );
        let mut s = session("enterprise");
        s.tenant_url = base;
        let req = api_request("GET", "/api/memory/settings", "?appVersion=1.2.4760", None);
        let resp = invoke_agent(&s, &req, "", None, "ws-2", "").unwrap();
        assert_eq!(resp.status, 204);
        assert_eq!(resp.body, "");
        let seen = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(seen.starts_with("POST /integration/quick-work/qbs-event HTTP/1.1"), "{seen}");
        assert!(seen.to_lowercase().contains("authorization: bearer jwt-1"));
        let body = seen.split_once("\r\n\r\n").unwrap().1.trim_start_matches('\n');
        let env: Value = serde_json::from_str(body).unwrap();
        assert_eq!(env["eventType"], "invokeAgent");
        assert_eq!(env["eventBody"]["invokeAgent"]["path"], "api/memory/settings");
        assert_eq!(env["eventBody"]["invokeAgent"]["queryParams"]["_method"], "GET");
        assert_eq!(env["eventBody"]["invokeAgent"]["workingSessionId"], "ws-2");
        server.join().unwrap();
    }

    #[test]
    fn invoke_http_error_is_mapped() {
        let (base, _rx, server) = mock_once("HTTP/1.1 403 Forbidden", "denied here");
        let mut s = session("gateway");
        s.tenant_url = base;
        let req = api_request("GET", "/api/x", "", None);
        let err = invoke_agent(&s, &req, "", None, "", "").unwrap_err();
        assert_eq!(err.code, "gateway-invoke 403");
        assert_eq!(err.detail.as_deref(), Some("denied here"));
        assert_eq!(err.to_json_value(), json!({"success": false, "error": "gateway-invoke 403", "detail": "denied here"}));
        server.join().unwrap();
    }

    #[test]
    fn invoke_rejects_attestation_and_missing_tenant() {
        let s = session("gateway");
        let req = api_request("POST", "/api/mcp/attestation-key", "", None);
        assert_eq!(invoke_agent(&s, &req, "", None, "", "").unwrap_err().code, "forbidden_path");
        let mut no_tenant = s.clone();
        no_tenant.tenant_url = String::new();
        let req = api_request("GET", "/api/x", "", None);
        assert_eq!(invoke_agent(&no_tenant, &req, "", None, "", "").unwrap_err().code, "no_tenant_url");
    }

    #[test]
    fn attestation_route_normalization() {
        for p in [
            "api/mcp/attestation-key",
            "/api/mcp/attestation-key",
            "/api/mcp/attestation-key?x=1",
            "//API/MCP/attestation-key",
            "/api/mcp/./attestation-key",
            "/api/x/../mcp/attestation-key",
            "/%61pi/mcp/attestation-key",
        ] {
            assert!(is_attestation_route(p), "{p}");
        }
        for p in [
            "api/mcp/attestation-key/extra",
            "api/mcp/attestation-keys",
            "api/other/attestation-key",
            "/api/mcp/attestation-key%2Fextra",
        ] {
            assert!(!is_attestation_route(p), "{p}");
        }
        // Malformed escape keeps the raw path, which no longer matches.
        assert!(!is_attestation_route("/api/mcp/%zzattestation-key"));
    }
}
