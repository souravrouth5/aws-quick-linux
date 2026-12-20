//! `amazonquick://` deep-link parsing, mirroring `deep-link.js`.
//! Primary scheme `amazonquick`, legacy alias `awsquick`.
//! Format: `scheme://<action>[/<segment>...][?key=value&...]`; for document
//! actions a `#fragment` matching `^[A-Za-z0-9_~-]{1,200}$` is kept.

use serde::Serialize;
use std::collections::BTreeMap;

pub const PRIMARY_SCHEME: &str = "amazonquick";
pub const LEGACY_SCHEME: &str = "awsquick";
pub const DOCUMENT_ACTION: &str = "document";
pub const SPACE_DOCUMENT_ACTION: &str = "space-document";
/// Sign-in return actions broadcast to every window.
pub const SIGN_IN_RETURN_ACTIONS: [&str; 4] = [
    "connector-refresh",
    "connector-auth-complete",
    "session-binding-complete",
    "external-agent-refresh",
];

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DeepLink {
    pub action: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment: Option<String>,
}

impl DeepLink {
    pub fn is_document_action(&self) -> bool {
        is_document_action(&self.action)
    }
    pub fn is_sign_in_return(&self) -> bool {
        SIGN_IN_RETURN_ACTIONS.contains(&self.action.as_str())
    }
}

pub fn is_document_action(action: &str) -> bool {
    action == DOCUMENT_ACTION || action == SPACE_DOCUMENT_ACTION
}

pub fn parse(raw: &str) -> Option<DeepLink> {
    if raw.is_empty() || raw.len() > 8192 {
        return None;
    }
    let (scheme, rest) = raw.split_once("://")?;
    if scheme != PRIMARY_SCHEME && scheme != LEGACY_SCHEME {
        return None;
    }
    let (hostpath, query, fragment) = split_url(rest);
    let mut parts = hostpath.split('/').filter(|s| !s.is_empty());
    let action = url_decode(parts.next()?).to_lowercase();
    if action.is_empty() {
        return None;
    }
    let path: Vec<String> = parts.map(url_decode).collect();
    let mut params = BTreeMap::new();
    if let Some(q) = query {
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            params.insert(url_decode(k), url_decode_plus(v));
        }
    }
    let fragment = if is_document_action(&action) {
        fragment.filter(|f| valid_section_fragment(f))
    } else {
        None
    };
    Some(DeepLink { action, params, path, fragment })
}

/// First `amazonquick://`/`awsquick://` argument in argv (cold-start link).
pub fn take_launch_deep_link(argv: &[String]) -> Option<DeepLink> {
    argv.iter()
        .find(|a| a.starts_with(&format!("{PRIMARY_SCHEME}://")) || a.starts_with(&format!("{LEGACY_SCHEME}://")))
        .and_then(|a| parse(a))
}

fn valid_section_fragment(f: &str) -> bool {
    !f.is_empty()
        && f.len() <= 200
        && f.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'~' || b == b'-')
}

fn split_url(rest: &str) -> (&str, Option<&str>, Option<String>) {
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, Some(url_decode(b))),
        None => (rest, None),
    };
    match before_frag.split_once('?') {
        Some((a, b)) => (a, Some(b), frag),
        None => (before_frag, None, frag),
    }
}

pub fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn url_decode_plus(s: &str) -> String {
    url_decode(&s.replace('+', " "))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_document_link() {
        let l = parse("amazonquick://document/abc123/My%20Doc#section-1").unwrap();
        assert_eq!(l.action, "document");
        assert_eq!(l.path, vec![String::from("abc123"), String::from("My Doc")]);
        assert_eq!(l.fragment.as_deref(), Some("section-1"));
        assert!(l.is_document_action());
    }
    #[test]
    fn legacy_scheme_and_params() {
        let l = parse("awsquick://connector-refresh?target=win%201").unwrap();
        assert_eq!(l.action, "connector-refresh");
        assert!(l.is_sign_in_return());
        assert_eq!(l.params["target"], "win 1");
    }
    #[test]
    fn rejects_other_schemes_and_long_fragments() {
        assert!(parse("https://document/x").is_none());
        let l = parse(&format!("amazonquick://document/x#{}", "a".repeat(201))).unwrap();
        assert_eq!(l.fragment, None);
        let l2 = parse("amazonquick://document/x#bad frag!").unwrap();
        assert_eq!(l2.fragment, None);
    }
    #[test]
    fn launch_arg_scan() {
        let argv: Vec<String> = vec![String::from("aws-quick-linux"), String::from("amazonquick://session-binding-complete")];
        assert_eq!(take_launch_deep_link(&argv).unwrap().action, "session-binding-complete");
    }
}
