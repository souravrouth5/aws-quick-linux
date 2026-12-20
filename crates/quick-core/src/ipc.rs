//! IPC channel surface between the renderer (original `preload.js`, run on
//! a fake `electron.ipcRenderer` transport) and this Rust shell.
//!
//! [`default_reply`] gives safe inert answers for the many channels that
//! are platform chrome (notch, screenshots, badges, spellcheck vocab,
//! update UI…) so the reused React renderer boots instead of crashing on a
//! missing handler. Channels with real behaviour (`get-sncs-jwt`,
//! `quick-suite-auth`, local-folder reads, …) are dispatched by the shell
//! before falling back to these defaults; see `ANALYSIS.md`.
//!
//! Gateway chat transport channels (`sncs-ws-*` primary + `sncs-team-ws-<n>-*`
//! slots) and `resolve-gateway-cell-host` are handled by `gui.rs` on top of
//! [`crate::sncs_ws`] / [`crate::discovery`], not by this table.
//!
//! `nook-invoke-agent` is handled by `gui.rs` on top of [`crate::invoke`]
//! (Gateway RPC or DataPlane qbs-event, both with the SNCS bearer token).
//!
//! NOT YET IMPLEMENTED (documented, returns the inert default):
//! the legacy `nook-ws-*` relay, the remaining AgentCore gateway family
//! (`nook-http-invoke`, uploads/DLP, S3 presign get/put,
//! `nook-quick-work-user-event`, …) and QuickCollab media/picker bridges.
//! Those need the remaining `nook-auth.js` handlers validated against a
//! live account; the transports they ride on (`sncs-ws-*` / AIDP browser
//! WebSocket), `get-sncs-jwt` and `nook-invoke-agent` are implemented.

use serde_json::{json, Value};

/// Channels implemented for real by the shell (handled before defaults).
pub const CORE_CHANNELS: &[&str] = &[
    "get-sncs-jwt",
    "resolve-gateway-cell-host",
    "sncs-ws-connect",
    "sncs-ws-send",
    "sncs-ws-send-raw",
    "sncs-ws-close",
    "nook-invalidate-sncs-session",
    "nook-invoke-agent",
    "nook-set-working-session-id",
    "nook-set-outpost-id",
    "nook-auth-state",
    "nook-set-credentials",
    "quick-suite-auth",
    "open-external",
    "openExternal",
    "select-folder",
    "select-project-folder",
    "list-local-folder",
    "read-local-file",
    "check-path",
    "create-project-folder",
    "inspect-project-folder",
    "reveal-project-folder",
    "show-os-notification",
    "clipboard-write",
    "clipboard-write-text",
    "quit-app",
    "check-microphone-permission",
    "get-rag-status",
];

pub fn is_core_channel(channel: &str) -> bool {
    CORE_CHANNELS.contains(&channel)
}

/// Inert default reply for a channel the shell does not implement.
/// Returns `None` only for unknown channels the renderer rarely probes;
/// callers should then reply `{"success":false,"error":"not_implemented"}`.
pub fn default_reply(channel: &str) -> Option<Value> {
    Some(match channel {
        // auth state: signed out, no credentials (renderer shows login)
        "nook-auth-state" => json!({"credentials": null, "user": null, "loggedIn": false}),
        "nook-credentials" => json!({"success": false}),
        "nook-set-credentials" => json!({"success": true}),
        "nook-set-working-session-id" | "nook-set-outpost-id" => Value::Null,
        "nook-log" => Value::Null,
        // platform checks
        "check-microphone-permission" => json!({"status": "granted"}), // Linux: no OS toggle to read (official behaviour)
        "get-system-idle-seconds" => json!(0),
        "get-rag-status" => json!({"status": "unavailable"}),
        "get-post-update-info" => Value::Null,
        "get-last-suspend-window" => Value::Null,
        // updates: this recreation does not self-update the Electron build
        "get-pending-update" => Value::Null,
        "get-update-channel" => json!("prod"),
        "get-update-hold" => Value::Null,
        "set-update-hold" => json!({"success": true}),
        "request-update-channel" => json!({"success": false}),
        // windows / relay (single-window shell)
        "windows:count" => json!(1),
        "windows:claim-once" => json!(true),
        "windows:notice" => json!(false),
        "windows:open" => json!({"success": false, "error": "single_window"}),
        "relay:get-state" => Value::Null,
        // dialogs the shell handles elsewhere / denies
        "confirm-acp-agent" | "confirm-mcp-server" => json!(false),
        "select-folder" | "select-project-folder" | "select-plugin-file" | "select-plugin-folder"
        | "select-plugin-package-file" | "select-mcp-config-file" | "select-skill-upload"
        | "select-skill-folder-upload" | "select-screen-source" => Value::Null,
        "get-screen-sources" => json!([]),
        "capture-png" => Value::Null,
        "show-share-border" | "hide-share-border" | "update-screenshot-shortcut" => Value::Null,
        // files/downloads chrome — handled for real where listed in CORE_CHANNELS
        "quickwork:download-file" | "quickwork:download-cached" | "quickwork:open-saved-download"
        | "quickwork:preview-file" | "quickwork:render-file-open" | "quickwork:render-file-read"
        | "quickwork:render-file-write" | "quickwork:render-file-close" | "quickwork:render-file-discard"
        | "quickwork:save-bytes-to-downloads" | "save-plugin-file" | "save-plugin-folder" => {
            json!({"success": false, "error": "not_implemented"})
        }
        "artifact-thumbnail:get" | "artifact-thumbnail:clear" | "artifact-thumbnail:render" => Value::Null,
        "print-to-pdf" => json!({"success": false, "error": "not_implemented"}),
        "export-logs" | "export-workstream-bundle" => json!({"success": false, "error": "not_implemented"}),
        "read-logs-window" => json!([]),
        "clear-all-data" => json!({"errors": []}),
        "quit-app" | "relaunch-app" | "restart-backend" | "reload-window" => Value::Null,
        // legacy relay / next-phase bridge family (see module docs)
        "nook-ws-connect" | "nook-ws-send" | "nook-ws-close" | "chat-ws:get-url"
        | "nook-sign-ws-url" | "nook-http-invoke"
        | "nook-quick-work-user-event" | "nook-upload-attachment"
        | "nook-gateway-upload" | "nook-gateway-describe-attachment-dlp"
        | "nook-describe-attachment-dlp" | "nook-s3-get" | "nook-s3-put"
        | "capability:mint" | "outpost:invoke-tool" | "quickCollab:readMedia" | "quickCollab:uploadMedia"
        | "kb-google-drive-picker-open" => {
            json!({"success": false, "error": "not_implemented_linux_v1"})
        }
        _ => return None,
    })
}

/// Scheme allowlist for `open-external`, mirroring `openExternalUrlAllowed.js`
/// (Linux build drops the macOS/Windows OS-settings deep links).
pub fn open_external_allowed(url: &str) -> bool {
    let lower = url.to_lowercase();
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("chrome://")
        || lower.starts_with("mailto:")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn core_auth_channel_has_real_handler() {
        assert!(is_core_channel("get-sncs-jwt"));
        assert!(is_core_channel("quick-suite-auth"));
        assert!(!is_core_channel("notch:set-enabled"));
    }
    #[test]
    fn defaults_cover_login_path() {
        // Renderer must boot to a signed-out login, not hang.
        assert_eq!(default_reply("nook-auth-state").unwrap()["loggedIn"], Value::Bool(false));
        assert_eq!(default_reply("check-microphone-permission").unwrap()["status"], "granted");
        assert_eq!(default_reply("windows:count").unwrap(), json!(1));
        // Gateway transport channels are implemented by the shell, not this table.
        assert!(default_reply("sncs-ws-connect").is_none());
        assert!(default_reply("resolve-gateway-cell-host").is_none());
        assert_eq!(default_reply("nook-http-invoke").unwrap()["error"], "not_implemented_linux_v1");
        assert!(default_reply("totally-unknown-channel").is_none());
    }
    #[test]
    fn open_external_allowlist() {
        assert!(open_external_allowed("https://example.com"));
        assert!(open_external_allowed("mailto:a@b.c"));
        assert!(!open_external_allowed("file:///etc/passwd"));
        assert!(!open_external_allowed("ms-settings:storagesense"));
    }
    #[test]
    fn remaining_chat_bridges_are_explicitly_unimplemented() {
        // Still-pending bridge family returns a clear marker.
        let v = default_reply("nook-gateway-upload").unwrap();
        assert_eq!(v["error"], "not_implemented_linux_v1");
        assert!(default_reply("resolve-gateway-cell-host").is_none());
        assert!(default_reply("sncs-ws-send").is_none());
    }
}
