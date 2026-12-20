//! AWS Signature Version 4 signing (header auth + presigned URLs),
//! as used by `nook-auth.js` for AgentCore (`bedrock-agentcore`) calls.
//! Implemented from the public AWS SigV4 specification; verified against
//! the AWS documentation test vector.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    crate::token::hex(&h.finalize())
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    hmac(&k_service, b"aws4_request")
}

#[derive(Debug, Clone)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
}

/// Canonical-request pieces. `headers` must be (lowercase-name, value) pairs.
pub fn canonical_request(
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    headers: &[(String, String)],
    signed_headers: &str,
    payload_hash: &str,
) -> String {
    let mut hs = String::new();
    for (k, v) in headers {
        hs.push_str(&format!("{}:{}\n", k.to_lowercase(), v.trim()));
    }
    format!("{method}\n{canonical_uri}\n{canonical_query}\n{hs}\n{signed_headers}\n{payload_hash}")
}

pub fn string_to_sign(datetime: &str, scope: &str, canonical_request: &str) -> String {
    format!("AWS4-HMAC-SHA256\n{datetime}\n{scope}\n{}", sha256_hex(canonical_request.as_bytes()))
}

pub fn signature(secret: &str, date: &str, region: &str, service: &str, sts: &str) -> String {
    crate::token::hex(&hmac(&signing_key(secret, date, region, service), sts.as_bytes()))
}

/// Percent-encode per AWS SigV4 rules (unreserved: A-Za-z0-9-_.~).
pub fn uri_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Build a presigned WS/HTTP URL (X-Amz-* query auth, 300 s like the
/// official `sigv4PresignUrl(..., 300)` usage).
pub fn presign_url(
    url: &str,
    creds: &Credentials,
    service: &str,
    region: &str,
    expires_secs: u32,
    datetime: &str, // yyyymmddThhmmssZ
) -> String {
    let date = &datetime[..8];
    let (base, _, query) = split_url(url);
    let path = url_path(url);
    let mut params: Vec<(String, String)> = parse_query(query);
    params.push(("X-Amz-Algorithm".into(), "AWS4-HMAC-SHA256".into()));
    params.push(("X-Amz-Credential".into(), format!("{}/{}/{}/{}/aws4_request", creds.access_key_id, date, region, service)));
    params.push(("X-Amz-Date".into(), datetime.into()));
    params.push(("X-Amz-Expires".into(), expires_secs.to_string()));
    params.push(("X-Amz-SignedHeaders".into(), "host".into()));
    if let Some(tok) = &creds.session_token {
        if !tok.is_empty() {
            params.push(("X-Amz-Security-Token".into(), tok.clone()));
        }
    }
    params.sort();
    let canonical_query: String = params.iter().map(|(k, v)| format!("{}={}", uri_encode(k), uri_encode(v))).collect::<Vec<_>>().join("&");
    let host = url_host(url);
    let headers = vec![("host".to_string(), host)];
    let cr = canonical_request("GET", &path, &canonical_query, &headers, "host", "UNSIGNED-PAYLOAD");
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let sts = string_to_sign(datetime, &scope, &cr);
    let sig = signature(&creds.secret_access_key, date, region, service, &sts);
    format!("{base}?{canonical_query}&X-Amz-Signature={sig}")
}

fn split_url(url: &str) -> (String, String, &str) {
    match url.split_once('?') {
        Some((b, q)) => (b.to_string(), url_path(url), q),
        None => (url.to_string(), url_path(url), ""),
    }
}
fn url_path(url: &str) -> String {
    let after_scheme = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    match after_scheme.find('/') {
        Some(i) => after_scheme[i..].split('?').next().unwrap_or("/").to_string(),
        None => "/".into(),
    }
}
fn url_host(url: &str) -> String {
    let after_scheme = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    after_scheme.split('/').next().unwrap_or("").to_string()
}
fn parse_query(q: &str) -> Vec<(String, String)> {
    if q.is_empty() {
        return Vec::new();
    }
    q.split('&')
        .filter(|s| !s.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (crate::deeplink::url_decode(k), crate::deeplink::url_decode(v))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    // AWS SigV4 documentation example (IAM ListUsers, 20150830T123600Z).
    #[test]
    fn aws_doc_vector() {
        let creds = Credentials {
            access_key_id: "AKIDEXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        };
        let dt = "20150830T123600Z";
        let date = "20150830";
        let headers = vec![
            ("content-type".into(), "application/x-www-form-urlencoded; charset=utf-8".into()),
            ("host".into(), "iam.amazonaws.com".into()),
            ("x-amz-date".into(), dt.into()),
        ];
        // AWS doc example is a GET with an empty payload (params in the query).
        let payload_hash = sha256_hex(b"");
        let cr = canonical_request("GET", "/", "Action=ListUsers&Version=2010-05-08", &headers, "content-type;host;x-amz-date", &payload_hash);
        let scope = format!("{date}/us-east-1/iam/aws4_request");
        let sts = string_to_sign(dt, &scope, &cr);
        let sig = signature(&creds.secret_access_key, date, "us-east-1", "iam", &sts);
        assert_eq!(sig, "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7");
    }
    #[test]
    fn presign_shape() {
        let creds = Credentials { access_key_id: "AK".into(), secret_access_key: "SK".into(), session_token: None };
        let u = presign_url("wss://bedrock-agentcore.us-west-2.amazonaws.com/chat?actorId=u-test4", &creds, "bedrock-agentcore", "us-west-2", 300, "20261219T000000Z");
        assert!(u.contains("X-Amz-Signature="), "{u}");
        assert!(u.contains("X-Amz-Expires=300"));
        assert!(u.contains("actorId"));
        assert!(u.starts_with("wss://bedrock-agentcore.us-west-2.amazonaws.com/chat?"));
    }
    #[test]
    fn uri_encode_rules() {
        assert_eq!(uri_encode("a b/c~d"), "a%20b%2Fc~d");
    }
}
