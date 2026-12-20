//! Sign-in page mechanics, mirroring the `quick-suite-auth` IPC handler in
//! the official `index.js`: spaceneedle mobile-auth URL, app-context
//! cookies, and extraction of the `mbtc` token from the returned DOM.

use serde::{Deserialize, Serialize};

/// Auth page URL. Stage `beta` only when `QUICKWORK_PROFILE_STAGE=integ`.
pub fn auth_url(stage_beta: bool) -> String {
    let stage = if stage_beta { "beta" } else { "alpha" };
    format!("https://spaceneedle-{stage}.amazon.com/sn/mobile/authentication?forceMobileApp=1")
}

pub fn stage_is_beta_from_env() -> bool {
    std::env::var("QUICKWORK_PROFILE_STAGE").map(|v| v == "integ").unwrap_or(false)
}

/// Cookies that make the server serve the mobile-app page carrying `#mbtc`.
/// (name, value) — value for `mobileAppVersion` is filled by the caller.
pub fn app_context_cookies(app_version: &str) -> [(&'static str, String); 3] {
    [
        ("mobileAppVersion", app_version.to_string()),
        ("mobileAppDeviceOS", "desktop".to_string()),
        ("mobileAppDistribution", "Desktop".to_string()),
    ]
}

/// JS evaluated in the auth window to set the cookies above on `.amazon.com`
/// (the only mechanism available to a WebKitGTK shell without a cookie API).
/// The caller first loads `https://spaceneedle-<stage>.amazon.com/`.
pub fn cookie_injection_script(app_version: &str) -> String {
    let mut s = String::from("for (const [n,v] of ");
    let pairs: Vec<String> = app_context_cookies(app_version)
        .iter()
        .map(|(n, v)| format!("[{n:?},{v:?}]"))
        .collect();
    s.push_str(&format!("[{}]) {{ document.cookie = n+'='+encodeURIComponent(v)+';domain=.amazon.com;path=/;Secure'; }}", pairs.join(",")));
    s
}

/// JS mirroring the official DOM poll: read `#mbtc` and `#page-config`.
pub const MBTC_EXTRACTION_SCRIPT: &str = r#"
(function() {
  var mbtcEl = document.getElementById('mbtc');
  var pageEl = document.getElementById('page-config');
  if (!mbtcEl) return null;
  var raw = (mbtcEl.innerHTML || mbtcEl.textContent || '').trim();
  if (!raw) return null;
  try {
    var decoded = raw.replace(/&amp;/g,'&').replace(/&lt;/g,'<')
      .replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&#39;/g,"'");
    var obj = JSON.parse(decoded);
    var mbtc = obj.mbtc || obj.token || null;
    if (!mbtc) return null;
    mbtc = decodeURIComponent(mbtc);
    var awsAccountId = null;
    if (pageEl) {
      try {
        var pageRaw = (pageEl.innerHTML||'').replace(/&quot;/g,'"').replace(/&amp;/g,'&');
        awsAccountId = JSON.parse(pageRaw).awsAccountId || null;
      } catch(e) {}
    }
    return JSON.stringify({mbtc: mbtc, awsAccountId: awsAccountId});
  } catch(e) { return null; }
})()"#;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MbtcResult {
    pub mbtc: String,
    #[serde(default)]
    pub aws_account_id: Option<String>,
}

/// Parse the string returned by [`MBTC_EXTRACTION_SCRIPT`] (or `null`).
/// Kept as a pure function so the scraping logic is unit-testable.
pub fn parse_mbtc_result(raw: Option<&str>) -> Option<MbtcResult> {
    let raw = raw?.trim();
    if raw.is_empty() || raw == "null" || raw == "\"null\"" {
        return None;
    }
    // WebKit may return the JS string result quoted / double-encoded.
    let inner: String = if raw.starts_with('"') {
        serde_json::from_str::<String>(raw).ok()?
    } else {
        raw.to_string()
    };
    let v: serde_json::Value = serde_json::from_str(&inner).ok()?;
    let mbtc_raw = v.get("mbtc").or_else(|| v.get("token"))?.as_str()?;
    let mbtc = url_decode_component(mbtc_raw);
    if mbtc.is_empty() {
        return None;
    }
    Some(MbtcResult {
        mbtc,
        aws_account_id: v.get("awsAccountId").and_then(|x| x.as_str()).map(str::to_string),
    })
}

/// Parse `#mbtc` element HTML directly (entity decode → JSON), mirroring
/// the inline script in the official handler. Useful for tests / fallback
/// HTML capture.
pub fn parse_mbtc_element_html(html: &str) -> Option<MbtcResult> {
    let decoded = html
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'");
    let v: serde_json::Value = serde_json::from_str(decoded.trim()).ok()?;
    let mbtc_raw = v.get("mbtc").or_else(|| v.get("token"))?.as_str()?;
    let mbtc = url_decode_component(mbtc_raw);
    if mbtc.is_empty() {
        return None;
    }
    Some(MbtcResult { mbtc, aws_account_id: None })
}

fn url_decode_component(s: &str) -> String {
    crate::deeplink::url_decode(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auth_url_stages() {
        assert!(auth_url(false).starts_with("https://spaceneedle-alpha.amazon.com/"));
        assert!(auth_url(true).starts_with("https://spaceneedle-beta.amazon.com/"));
        assert!(auth_url(false).contains("forceMobileApp=1"));
    }
    #[test]
    fn cookies_match_official() {
        let c = app_context_cookies("1.2.4760");
        assert_eq!(c[0], ("mobileAppVersion", "1.2.4760".into()));
        assert_eq!(c[1].1, "desktop");
        assert_eq!(c[2].1, "Desktop");
        assert!(cookie_injection_script("1.2.4760").contains("mobileAppDistribution"));
    }
    #[test]
    fn parses_extraction_result() {
        let r = parse_mbtc_result(Some(r#"{"mbtc":"tok%3D%3D","awsAccountId":"123456789012"}"#)).unwrap();
        assert_eq!(r.mbtc, "tok==");
        assert_eq!(r.aws_account_id.as_deref(), Some("123456789012"));
        assert!(parse_mbtc_result(None).is_none());
        assert!(parse_mbtc_result(Some("null")).is_none());
        // double-encoded (JS string containing JSON)
        let dbl = serde_json::to_string(r#"{"mbtc":"abc"}"#).unwrap();
        assert_eq!(parse_mbtc_result(Some(&dbl)).unwrap().mbtc, "abc");
    }
    #[test]
    fn parses_element_html_entities() {
        let r = parse_mbtc_element_html("{&quot;mbtc&quot;:&quot;xyz&amp;1&quot;}").unwrap();
        assert_eq!(r.mbtc, "xyz&1");
    }
}
