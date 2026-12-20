//! GTK4 + WebKitGTK shell (x86_64 Linux, `--features gui`).
//!
//! Reuses the extracted official renderer + preload.js (see
//! scripts/extract-installer.sh; nothing Amazon-owned is in this repo)
//! over the JS transport shim in assets/shim.js. Core IPC dispatch lives
//! in quick-core where possible; this file only owns windows/dialogs.
//!
//! Compile-verified and smoke-tested (real extracted renderer boots and drives
//! the IPC bridge) on x86_64 Linux Mint 22.3 / Ubuntu 26.04 arm64 with GTK4 +
//! WebKitGTK 6.0 (`webkit6` 0.6, `gtk4` 0.11). The helper runs under Wine.

use gtk4::gdk::prelude::*;
use gtk4::prelude::*;
use quick_core::helper;
use quick_core::ipc;
use quick_core::localfs;
use quick_core::{auth, deeplink, discovery, invoke, sncs, sncs_ws, token, Config};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::Duration;
use webkit6::prelude::*;

const SHIM_JS: &str = include_str!("../../../assets/shim.js");
const APP_VERSION: &str = "1.2.4760"; // extracted from official package.json

/// Events pushed from worker/WS threads to the GLib main loop.
enum BridgeEvent {
    /// Resolve a renderer IPC invoke promise (`window.__qwResolve`).
    Reply { id: Value, value: Value },
    /// Lifecycle/message event for one `sncs-ws` / `sncs-team-ws-N` slot.
    Ws { prefix: String, gen: u64, event: sncs_ws::SocketEvent },
}

struct WsSlot {
    cmd: Sender<sncs_ws::WsCommand>,
    open: Arc<AtomicBool>,
    /// Pending `sncs-ws-connect` promise id, resolved on Open / ConnectFailed.
    pending_id: Option<Value>,
    gen: u64,
}

struct AppState {
    cfg: Config,
    instance_token: String,
    /// Loopback port serving the renderer *and* proxying `/auth/*` + `/local/*`
    /// to the helper (same-origin for the page, with the bearer token attached).
    renderer_port: u16,
    #[allow(dead_code)] // kept alive for its Drop impl (reaps the helper child)
    helper: Option<helper::Helper>,
    mbtc: Option<auth::MbtcResult>,
    credentials: Option<Value>,
    events_tx: Sender<BridgeEvent>,
    events_rx: Option<Receiver<BridgeEvent>>,
    ws_slots: HashMap<String, WsSlot>,
    next_ws_gen: u64,
    discovery: discovery::DiscoveryCache,
    /// Cached/coalesced SNCS session (Arc so worker threads can share it).
    sncs_cache: std::sync::Arc<sncs::SncsCache>,
    /// Pushed by the renderer on cloud connect (`nook-set-working-session-id`).
    working_session_id: String,
    /// Outpost id for SNCS tool-session reuse (`nook-set-outpost-id`).
    outpost_id: String,
}

pub fn launch(cfg: Config) -> ExitCode {
    let instance_token = token::generate_instance_token().unwrap_or_default();

    // The official renderer is an ES-module Vite bundle, which WebKit refuses
    // to fetch from a file:// origin (CORS). Serve the extracted renderer on an
    // ephemeral loopback port, and proxy the helper's same-origin `/auth/*` +
    // `/local/*` routes through it (Electron injects the instance bearer token
    // via webRequest; the proxy does the same server-side).
    let renderer = if cfg.renderer_index().exists() {
        let root = cfg.renderer_index().parent().map(PathBuf::from).unwrap_or_default();
        match serve_renderer(&root, cfg.outpost_port, &instance_token) {
            Some((url, port)) => Some((url, port)),
            None => {
                eprintln!("[aws-quick-linux] failed to start local renderer server for {}", root.display());
                None
            }
        }
    } else {
        None
    };
    let renderer_url = renderer.as_ref().map(|(u, _)| u.clone());
    let renderer_port = renderer.as_ref().map(|(_, p)| *p).unwrap_or(cfg.outpost_port);

    // Spawn the helper now but do NOT block the window on it: under Wine it
    // takes ~15-20s to boot. Readiness is reported by a background health
    // probe; the renderer retries its session calls in the meantime.
    let helper = match helper::resolve_helper_command(&cfg) {
        Some(cmd) => match helper::Helper::spawn(&cmd, &cfg, &instance_token) {
            Ok(h) => {
                eprintln!("[aws-quick-linux] helper spawned (outpost port {})", h.outpost_port);
                Some(h)
            }
            Err(e) => {
                eprintln!("[aws-quick-linux] helper spawn failed: {e}");
                None
            }
        },
        None => {
            eprintln!("[aws-quick-linux] no helper found; run scripts/extract-installer.sh");
            None
        }
    };

    let (events_tx, events_rx) = mpsc::channel();
    let state = Rc::new(RefCell::new(AppState {
        cfg: cfg.clone(),
        instance_token: instance_token.clone(),
        renderer_port,
        helper,
        mbtc: None,
        credentials: None,
        events_tx,
        events_rx: Some(events_rx),
        ws_slots: HashMap::new(),
        next_ws_gen: 1,
        discovery: discovery::DiscoveryCache::default(),
        sncs_cache: std::sync::Arc::new(sncs::SncsCache::default()),
        working_session_id: String::new(),
        outpost_id: String::new(),
    }));

    if state.borrow().helper.is_some() {
        let probe_cfg = cfg.clone();
        let probe_token = instance_token.clone();
        std::thread::spawn(move || {
            // Wine cold starts can take minutes on old laptops: keep probing
            // in the background instead of giving up after one 90 s window.
            let mut waited = 0u64;
            loop {
                if helper::wait_healthy(&probe_cfg, &probe_token, Duration::from_secs(15)) {
                    eprintln!("[aws-quick-linux] helper healthy at {}", probe_cfg.outpost_url());
                    return;
                }
                waited += 15;
                if waited >= 600 {
                    eprintln!("[aws-quick-linux] helper not healthy after {waited}s (the renderer keeps retrying)");
                    return;
                }
            }
        });
    }

    let app = gtk4::Application::builder()
        .application_id("dev.awsquick.linux")
        .build();

    let launch_link = deeplink::take_launch_deep_link(&std::env::args().collect::<Vec<_>>());

    app.connect_activate(move |app| {
        let window = gtk4::ApplicationWindow::builder()
            .application(app)
            .title("AWS Quick (Linux, unofficial)")
            .default_width(1280)
            .default_height(800)
            .build();

        let header = gtk4::HeaderBar::new();
        window.set_titlebar(Some(&header));
        // Taskbar/window icon from the hicolor theme (installed by the deb).
        window.set_icon_name(Some("aws-quick-linux"));

        let webview = webkit6::WebView::new();
        if let Some(settings) = webkit6::prelude::WebViewExt::settings(&webview) {
            settings.set_enable_developer_extras(cfg_force_devtools());
            // Mirror the renderer's console into our stdout while debugging:
            // the chat transport logs its dial/close reasons there.
            if std::env::var("AWS_QUICK_DEBUG").map(|v| v == "1").unwrap_or(false) {
                settings.set_enable_write_console_messages_to_stdout(true);
            }
            // Low-memory laptops: the user session usually cannot open the GPU
            // render node (falls back to software anyway) and the reused
            // renderer is a DOM app, so skip accelerated compositing and keep
            // caches minimal.
            settings.set_hardware_acceleration_policy(webkit6::HardwareAccelerationPolicy::Never);
            settings.set_enable_page_cache(false);
            settings.set_enable_offline_web_application_cache(false);
        }
        if let Some(context) = webkit6::WebContext::default() {
            context.set_cache_model(webkit6::CacheModel::DocumentViewer);
        }

        install_bridge(&webview, &window, state.clone());

        if let Some(url) = renderer_url.clone() {
            webview.load_uri(&url);
        } else {
            webview.load_html(
                &format!(
                    "<html><body style='font-family:sans-serif;background:#111;color:#eee;padding:2em'>\
                     <h2>AWS Quick for Linux (unofficial Rust shell)</h2>\
                     <p>Renderer not extracted yet. Run <code>scripts/extract-installer.sh</code>, \
                     then relaunch.</p><p>Expected: {}</p></body></html>",
                    cfg.renderer_index().display()
                ),
                None,
            );
        }
        window.set_child(Some(&webview));
        window.present();

        // Drain the helper's stdout channel (port/LEP announcements, logs) so
        // it never fills up while the helper runs.
        let drain_state = state.clone();
        gtk4::glib::timeout_add_local(Duration::from_secs(1), move || {
            let mut exit = None;
            if let Some(h) = drain_state.borrow_mut().helper.as_mut() {
                h.poll_more();
                if let Ok(Some(status)) = h.try_wait() {
                    exit = Some(status);
                }
            }
            if let Some(status) = exit {
                eprintln!("[aws-quick-linux] helper exited: {status}");
                drain_state.borrow_mut().helper = None;
            }
            gtk4::glib::ControlFlow::Continue
        });

        if let Some(link) = launch_link.clone() {
            let webview = webview.clone();
            gtk4::glib::timeout_add_local_once(Duration::from_secs(2), move || {
                emit(&webview, "deep-link-callback", json!([link_to_value(&link)]));
            });
        }
    });

    // Keep the helper child reaped with us (best effort: killed on drop
    // when the process exits; Wine children may need the wrapper script).
    // Pass an explicit argv: GTK's Application parses the process arguments
    // and would treat the CLI word `launch` as a file to open ("This
    // application can not open files") when started from the desktop entry.
    let status = app.run_with_args(&["aws-quick-linux"]);
    ExitCode::from(status.get())
}

/// Serve the extracted renderer directory over 127.0.0.1 on an ephemeral port,
/// and reverse-proxy the helper's `/auth/*`, `/local/*` and `/health` routes on
/// the same origin (injecting `Authorization: Bearer <instance-token>`, like
/// Electron's `onBeforeSendHeaders` does). That avoids CORS preflights from the
/// renderer origin and keeps the bearer token out of page JS.
/// Returns `(index_url, port)`. Std-only; loopback only; rejects `..`.
fn serve_renderer(root: &Path, outpost_port: u16, instance_token: &str) -> Option<(String, u16)> {
    let root = root.canonicalize().ok()?;
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).ok()?;
    let port = listener.local_addr().ok()?.port();
    eprintln!("[aws-quick-linux] renderer server http://localhost:{port} (helper proxy -> 127.0.0.1:{outpost_port})");
    let token = instance_token.to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let root = root.clone();
            let token = token.clone();
            std::thread::spawn(move || handle_renderer_conn(stream, &root, outpost_port, &token));
        }
    });
    Some((format!("http://localhost:{port}/index.html"), port))
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn handle_renderer_conn(
    mut stream: std::net::TcpStream,
    root: &Path,
    outpost_port: u16,
    token: &str,
) {
    use std::io::Read;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            return;
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let first = header_text.split("\r\n").next().unwrap_or("");
    let mut it = first.split_whitespace();
    let method = it.next().unwrap_or("");
    let target = it.next().unwrap_or("/");
    if method.is_empty() || !target.starts_with('/') {
        let _ = write_http(&mut stream, 400, "text/plain", b"bad request", false);
        return;
    }
    let mut content_length = 0usize;
    let mut is_upgrade = false;
    for line in header_text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            match name.trim().to_ascii_lowercase().as_str() {
                "content-length" => content_length = val.trim().parse().unwrap_or(0),
                "upgrade" => is_upgrade = val.trim().eq_ignore_ascii_case("websocket"),
                _ => {}
            }
        }
    }
    let raw_path = target.split(['?', '#']).next().unwrap_or("/");
    let decoded = percent_decode(raw_path);
    let is_helper_route = decoded == "/health"
        || decoded == "/auth"
        || decoded.starts_with("/auth/")
        || decoded == "/local"
        || decoded.starts_with("/local/");
    if is_helper_route {
        while buf.len() < header_end + content_length {
            match stream.read(&mut tmp) {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        let body_end = buf.len().min(header_end + content_length);
        proxy_to_helper(
            stream,
            &header_text,
            &buf[header_end..body_end],
            outpost_port,
            token,
            is_upgrade,
        );
        return;
    }
    let head_only = method == "HEAD";
    if method != "GET" && !head_only {
        let _ = write_http(&mut stream, 405, "text/plain", b"method not allowed", false);
        return;
    }
    let rel = decoded.trim_start_matches('/');
    let rel = if rel.is_empty() { "index.html" } else { rel };
    if rel.split('/').any(|c| c == ".." || c == ".") || rel.contains('\0') {
        let _ = write_http(&mut stream, 403, "text/plain", b"forbidden", head_only);
        return;
    }
    let mut path = root.join(rel);
    if path.is_dir() {
        path = path.join("index.html");
    }
    let Ok(canon) = path.canonicalize() else {
        let _ = write_http(&mut stream, 404, "text/plain", b"not found", head_only);
        return;
    };
    if !canon.starts_with(root) {
        let _ = write_http(&mut stream, 403, "text/plain", b"forbidden", head_only);
        return;
    }
    let Ok(body) = std::fs::read(&canon) else {
        let _ = write_http(&mut stream, 404, "text/plain", b"not found", head_only);
        return;
    };
    let _ = write_http(&mut stream, 200, content_type(&canon), &body, head_only);
}

fn proxy_to_helper(
    mut client: std::net::TcpStream,
    header_text: &str,
    body: &[u8],
    outpost_port: u16,
    token: &str,
    is_upgrade: bool,
) {
    use std::io::Write;
    let upstream = match std::net::TcpStream::connect(("127.0.0.1", outpost_port)) {
        Ok(s) => s,
        Err(e) => {
            let _ = write_http(&mut client, 502, "text/plain", format!("helper unreachable: {e}").as_bytes(), false);
            return;
        }
    };
    let mut lines = header_text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut out = String::with_capacity(header_text.len() + 128);
    out.push_str(first);
    out.push_str("\r\n");
    for line in lines {
        if line.is_empty() {
            break;
        }
        let lname = line.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
        // Replace auth + connection; drop Origin/Referer so the helper's CORS
        // checks see a loopback tool call rather than a cross-origin browser.
        if lname == "authorization"
            || lname == "origin"
            || lname == "referer"
            || (!is_upgrade && lname == "connection")
        {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    if !token.is_empty() {
        out.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    if !is_upgrade {
        out.push_str("Connection: close\r\n");
    }
    out.push_str("\r\n");
    let mut upstream = upstream;
    if upstream.write_all(out.as_bytes()).is_err()
        || upstream.write_all(body).is_err()
        || upstream.flush().is_err()
    {
        return;
    }
    let _ = client.set_read_timeout(None);
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(600)));
    if is_upgrade {
        let _ = upstream.set_read_timeout(None);
        let (mut client_rd, mut upstream_wr) = match (client.try_clone(), upstream.try_clone()) {
            (Ok(a), Ok(b)) => (a, b),
            _ => return,
        };
        let pump = std::thread::spawn(move || {
            let _ = std::io::copy(&mut client_rd, &mut upstream_wr);
            let _ = upstream_wr.shutdown(std::net::Shutdown::Write);
        });
        let _ = std::io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(std::net::Shutdown::Both);
        let _ = pump.join();
    } else {
        let _ = std::io::copy(&mut upstream, &mut client);
        let _ = client.flush();
    }
}

fn write_http(
    stream: &mut std::net::TcpStream,
    status: u16,
    ctype: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    use std::io::Write;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    if !head_only {
        stream.write_all(body)?;
    }
    stream.flush()
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = (b[i + 1] as char).to_digit(16);
            let lo = (b[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn content_type(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "map" => "application/json",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "txt" | "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn cfg_force_devtools() -> bool {
    std::env::var("AWS_QUICK_DEVTOOLS").map(|v| v == "1").unwrap_or(false)
}

fn link_to_value(link: &deeplink::DeepLink) -> Value {
    serde_json::to_value(link).unwrap_or(Value::Null)
}

/// Inject shim + original preload.js (runtime-extracted, not in this repo).
fn install_bridge(webview: &webkit6::WebView, window: &gtk4::ApplicationWindow, state: Rc<RefCell<AppState>>) {
    let env_json = {
        let st = state.borrow();
        serde_json::to_string(&serde_json::json!({
            "APP_VERSION": APP_VERSION,
            "APP_CHANNEL": "prod",
            "GIT_COMMIT": "unknown",
            "QUICKWORK_CLOUD_MODE": "1",
            "QUICKWORK_BUILD_STAGE": "prod",
            // The renderer calls the helper via the same-origin loopback proxy
            // served beside the assets (preload derives outpostUrl from this).
            "QUICKWORK_OUTPOST_PORT": st.renderer_port.to_string(),
            "HYPERVISOR_PORT": st.renderer_port.to_string(),
            "ASSET_PORT": quick_core::config::ASSET_PORT.to_string(),
            "QUICKWORK_SANDBOX_PORT": quick_core::config::SANDBOX_PORT.to_string(),
        }))
        .unwrap_or_else(|_| "{}".into())
    };
    let mut script = SHIM_JS.replace("__QW_ENV_JSON__", &env_json);
    // Renderer diagnostics: forward load-time JS errors to the Rust stderr via
    // the bridge (channel "__diag__") so a blank window is explainable.
    script.push_str(
        "\n;(function(){\n\
         function __qwDiag(kind, msg) {\n\
           try { window.webkit.messageHandlers.quickworkBridge.postMessage(JSON.stringify({kind:'send', channel:'__diag__', args:[String(kind), String(msg)]})); } catch (_) {}\n\
         }\n\
         window.addEventListener('error', function(e) {\n\
           __qwDiag('error', (e.message || 'error') + ' @ ' + (e.filename || '') + ':' + (e.lineno || 0));\n\
         });\n\
         window.addEventListener('unhandledrejection', function(e) {\n\
           var r = e.reason; __qwDiag('rejection', (r && (r.stack || r.message)) || String(r));\n\
         });\n\
         try {\n",
    );
    let preload_path = state.borrow().cfg.preload_js();
    if let Ok(preload) = std::fs::read_to_string(&preload_path) {
        script.push_str(&preload);
        script.push_str("\n} catch (e) { __qwDiag('preload-error', (e && (e.stack || e.message)) || String(e)); }\n})();\n");
    } else {
        script.push_str("\n} catch (e) { __qwDiag('preload-error', String(e)); }\n})();\n");
        eprintln!("[aws-quick-linux] preload.js not found at {} — renderer will use its browser fallback", preload_path.display());
    }
    let Some(manager) = webview.user_content_manager() else { return };
    manager.add_script(&webkit6::UserScript::new(
        &script,
        webkit6::UserContentInjectedFrames::TopFrame,
        webkit6::UserScriptInjectionTime::Start,
        &[],
        &[],
    ));
    manager.register_script_message_handler("quickworkBridge", None);
    let window = window.clone();
    let bridge_state = state.clone();
    manager.connect_script_message_received(None, move |_, message: &webkit6::javascriptcore::Value| {
        let text = message.to_str().to_string();
        handle_bridge_message(&text, &window, &bridge_state);
    });

    // Drain worker-thread replies and Gateway WS events on the main loop (the
    // only thread allowed to evaluate JS in the WebView).
    let pump_rx = state.borrow_mut().events_rx.take();
    if let Some(rx) = pump_rx {
        let pump_state = state.clone();
        let pump_webview = webview.clone();
        gtk4::glib::timeout_add_local(Duration::from_millis(15), move || {
            loop {
                match rx.try_recv() {
                    Ok(ev) => handle_bridge_event(ev, &pump_webview, &pump_state),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => return gtk4::glib::ControlFlow::Break,
                }
            }
            gtk4::glib::ControlFlow::Continue
        });
    }
}

fn handle_bridge_message(text: &str, window: &gtk4::ApplicationWindow, state: &Rc<RefCell<AppState>>) {
    // The connected closure does not carry the webview; replies go through
    // the window's first child (the main WebView). See reply() below.
    let Some(webview) = window.child().and_then(|w| w.downcast::<webkit6::WebView>().ok()) else {
        return;
    };
    let _ = text;
    let _ = &webview;
    dispatch(text, &webview, window, state);
}

fn emit(webview: &webkit6::WebView, channel: &str, args: Value) {
    let script = format!(
        "window.__qwEmit && window.__qwEmit({}, {})",
        serde_json::to_string(channel).unwrap(),
        serde_json::to_string(&args).unwrap()
    );
    webview.evaluate_javascript(&script, None, None, None::<&gtk4::gio::Cancellable>, |_| {});
}

fn reply(webview: &webkit6::WebView, id: &Value, value: Value) {
    if id.is_null() {
        return;
    }
    let payload = serde_json::to_string(&serde_json::to_string(&value).unwrap_or_else(|_| "null".into()))
        .unwrap_or_else(|_| "\"null\"".into());
    let script = format!("window.__qwResolve && window.__qwResolve({}, {})", id, payload);
    webview.evaluate_javascript(&script, None, None, None::<&gtk4::gio::Cancellable>, |_| {});
}

fn dispatch(text: &str, webview: &webkit6::WebView, window: &gtk4::ApplicationWindow, state: &Rc<RefCell<AppState>>) {
    let Ok(msg) = serde_json::from_str::<Value>(text) else { return };
    let channel = msg.get("channel").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let args = msg.get("args").cloned().unwrap_or(json!([]));
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    let kind = msg.get("kind").and_then(|v| v.as_str()).unwrap_or("invoke");

    if channel == "__diag__" {
        let what = arg_str(&args, 0).unwrap_or_default();
        let detail = arg_str(&args, 1).unwrap_or_default();
        eprintln!("[renderer:{what}] {detail}");
        return;
    }
    if std::env::var("AWS_QUICK_DEBUG").map(|v| v == "1").unwrap_or(false) {
        eprintln!("[bridge] {kind} {channel} {}", args);
    }

    // Gateway WS proxy channels (primary + team slots) and async network calls.
    if let Some((prefix, action)) = sncs_ws::parse_channel(&channel) {
        handle_ws_channel(webview, state, &prefix, action, &args, &id);
        return;
    }
    match channel.as_str() {
        "get-sncs-jwt" => {
            start_sncs_jwt_fetch(state, id);
            return;
        }
        "resolve-gateway-cell-host" => {
            start_cell_host_fetch(state, &args, id);
            return;
        }
        "nook-invoke-agent" => {
            start_invoke_agent(state, &args, id);
            return;
        }
        _ => {}
    }

    // Async flows first: they reply later, from dialog callbacks.
    match channel.as_str() {
        "quick-suite-auth" => {
            start_auth_flow(webview, window, state, Some(id));
            return;
        }
        "select-folder" | "select-project-folder" => {
            start_folder_picker(webview, window, id, &channel);
            return;
        }
        "quit-app" => {
            window.application().map(|a| a.quit());
            return;
        }
        _ => {}
    }

    let value = handle_sync(&channel, &args, state);
    if kind == "invoke" {
        reply(webview, &id, value);
    }
}

fn arg_str(args: &Value, i: usize) -> Option<String> {
    args.get(i).and_then(|v| v.as_str()).map(str::to_string)
}

fn handle_sync(channel: &str, args: &Value, state: &Rc<RefCell<AppState>>) -> Value {
    let st = state.borrow();
    match channel {
        "nook-auth-state" => json!({
            "credentials": st.credentials.clone(),
            "user": null,
            "loggedIn": st.mbtc.is_some() || st.credentials.is_some(),
        }),
        "nook-set-credentials" => {
            drop(st);
            let mut st = state.borrow_mut();
            st.credentials = args.get(0).cloned();
            json!({"success": true})
        }
        "open-external" => {
            let url = arg_str(args, 0).unwrap_or_default();
            if !ipc::open_external_allowed(&url) {
                return json!({"success": false, "error": "blocked_scheme"});
            }
            let _ = std::process::Command::new("xdg-open").arg(&url).spawn();
            Value::Null
        }
        "clipboard-write-text" => {
            if let Some(text) = arg_str(args, 0) {
                if let Some(display) = gtk4::gdk::Display::default() {
                    display.clipboard().set_text(&text);
                }
            }
            Value::Null
        }
        "clipboard-write" => Value::Null,
        "nook-invalidate-sncs-session" => {
            st.sncs_cache.invalidate();
            Value::Null
        }
        "nook-set-working-session-id" => {
            drop(st);
            state.borrow_mut().working_session_id = arg_str(args, 0).unwrap_or_default();
            Value::Null
        }
        "nook-set-outpost-id" => {
            drop(st);
            state.borrow_mut().outpost_id = arg_str(args, 0).unwrap_or_default();
            Value::Null
        }
        "show-os-notification" => {
            let title = args.get(0).and_then(|v| v.get("title")).and_then(|v| v.as_str()).unwrap_or("AWS Quick");
            let body = args.get(0).and_then(|v| v.get("body")).and_then(|v| v.as_str()).unwrap_or("");
            let _ = std::process::Command::new("notify-send").arg(title).arg(body).spawn();
            json!({"success": true})
        }
        "check-path" => {
            let p = arg_str(args, 0).unwrap_or_default();
            match std::fs::metadata(&p) {
                Ok(md) => json!({"exists": true, "is_file": md.is_file(), "is_directory": md.is_dir()}),
                Err(_) => json!({"exists": false, "is_file": false, "is_directory": false}),
            }
        }
        "list-local-folder" => list_local_folder(args, &st),
        "read-local-file" => read_local_file(args, &st),
        _ => ipc::default_reply(channel)
            .unwrap_or_else(|| json!({"success": false, "error": "not_implemented"})),
    }
}

fn handle_ws_channel(
    webview: &webkit6::WebView,
    state: &Rc<RefCell<AppState>>,
    prefix: &str,
    action: sncs_ws::WsAction,
    args: &Value,
    id: &Value,
) {
    use sncs_ws::{WsAction, WsCommand};
    match action {
        WsAction::Connect => {
            let opts = args.get(0).cloned().unwrap_or(json!({}));
            let url = opts.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let mut headers = Vec::new();
            if let Some(map) = opts.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in map {
                    if let Some(s) = v.as_str() {
                        headers.push((k.clone(), s.to_string()));
                    }
                }
            }
            if url.is_empty() {
                reply(webview, id, json!({"success": false, "error": "invalid URL"}));
                return;
            }
            start_ws_connect(webview, state, prefix.to_string(), url, headers, id.clone());
        }
        WsAction::Send | WsAction::SendRaw => {
            let json = arg_str(args, 0).unwrap_or_default();
            let ok = {
                let st = state.borrow();
                match st.ws_slots.get(prefix) {
                    Some(slot) if slot.open.load(Ordering::SeqCst) => {
                        let cmd = if action == WsAction::Send {
                            WsCommand::SendJson(json)
                        } else {
                            WsCommand::SendRaw(json)
                        };
                        slot.cmd.send(cmd).is_ok()
                    }
                    _ => false,
                }
            };
            reply(webview, id, json!(ok));
        }
        WsAction::Close => {
            let code = args.get(0).and_then(|v| v.as_u64()).unwrap_or(1000) as u32;
            let reason = arg_str(args, 1).unwrap_or_default();
            {
                let st = state.borrow();
                if let Some(slot) = st.ws_slots.get(prefix) {
                    slot.open.store(false, Ordering::SeqCst);
                    let _ = slot.cmd.send(WsCommand::Close(code, reason));
                }
            }
            reply(webview, id, Value::Null);
        }
    }
}

fn start_ws_connect(
    webview: &webkit6::WebView,
    state: &Rc<RefCell<AppState>>,
    prefix: String,
    url: String,
    headers: Vec<(String, String)>,
    id: Value,
) {
    let (cmd_tx, cmd_rx) = mpsc::channel();
    let open = Arc::new(AtomicBool::new(false));
    let (old, gen, events_tx) = {
        let mut st = state.borrow_mut();
        let gen = st.next_ws_gen;
        st.next_ws_gen += 1;
        let slot = WsSlot {
            cmd: cmd_tx,
            open,
            pending_id: Some(id),
            gen,
        };
        let old = st.ws_slots.insert(prefix.clone(), slot);
        (old, gen, st.events_tx.clone())
    };
    if let Some(old) = old {
        // Supersede the previous socket for this slot without emitting events.
        let _ = old.cmd.send(sncs_ws::WsCommand::Shutdown);
        if let Some(old_id) = old.pending_id {
            reply(webview, &old_id, json!({"success": false, "error": "connection superseded"}));
        }
    }
    std::thread::spawn(move || {
        let event_prefix = prefix.clone();
        sncs_ws::run_gateway_socket(url, headers, cmd_rx, move |event| {
            let _ = events_tx.send(BridgeEvent::Ws {
                prefix: event_prefix.clone(),
                gen,
                event,
            });
        });
    });
}

fn start_sncs_jwt_fetch(state: &Rc<RefCell<AppState>>, id: Value) {
    let (outpost, token, tx, cache) = {
        let st = state.borrow();
        (
            st.cfg.outpost_url(),
            st.instance_token.clone(),
            st.events_tx.clone(),
            st.sncs_cache.clone(),
        )
    };
    std::thread::spawn(move || {
        // The renderer needs a fresh token when it (re)opens the bidi WS.
        let value = match cache.get(true, || sncs::fetch(&outpost, &token)) {
            Ok(session) => serde_json::to_value(session).unwrap_or(Value::Null),
            Err(e) => e.to_json_value(),
        };
        let _ = tx.send(BridgeEvent::Reply { id, value });
    });
}

fn start_cell_host_fetch(state: &Rc<RefCell<AppState>>, args: &Value, id: Value) {
    let fresh = args.get(0).and_then(|v| v.as_bool()).unwrap_or(false);
    let (outpost, token, tx, cache, sncs_cache) = {
        let st = state.borrow();
        (
            st.cfg.outpost_url(),
            st.instance_token.clone(),
            st.events_tx.clone(),
            st.discovery.clone(),
            st.sncs_cache.clone(),
        )
    };
    std::thread::spawn(move || {
        let value = match sncs_cache.get(false, || sncs::fetch(&outpost, &token)) {
            Ok(session) => match discovery::fetch_for_session(
                &cache,
                session.provider.as_deref(),
                &session.tenant_url,
                &session.jwt,
                session.account_id.as_deref(),
                fresh,
            ) {
                Ok(host) => json!(host),
                Err(e) => {
                    if std::env::var("AWS_QUICK_DEBUG").map(|v| v == "1").unwrap_or(false) {
                        eprintln!("[aws-quick-linux] {e}");
                    }
                    json!({"error": e})
                }
            },
            Err(e) => e.to_json_value(),
        };
        let _ = tx.send(BridgeEvent::Reply { id, value });
    });
}

/// `nook-invoke-agent`: relay an api_request through the SNCS session, on a
/// worker thread so the UI never blocks on the network.
fn start_invoke_agent(state: &Rc<RefCell<AppState>>, args: &Value, id: Value) {
    let body = arg_str(args, 0).unwrap_or_default();
    let runtime_arn = arg_str(args, 1).unwrap_or_default();
    let agent_id = arg_str(args, 2).filter(|a| !a.is_empty());
    let (outpost, token, tx, working, outpost_id, sncs_cache) = {
        let st = state.borrow();
        (
            st.cfg.outpost_url(),
            st.instance_token.clone(),
            st.events_tx.clone(),
            st.working_session_id.clone(),
            st.outpost_id.clone(),
            st.sncs_cache.clone(),
        )
    };
    std::thread::spawn(move || {
        let value = match invoke::ApiRequest::from_json_str(&body) {
            Err(e) => json!({"success": false, "error": e}),
            Ok(req) => match sncs_cache.get(false, || sncs::fetch(&outpost, &token)) {
                Err(e) => invoke::InvokeError::from_sncs(&e).to_json_value(),
                Ok(session) => match invoke::invoke_agent(
                    &session,
                    &req,
                    &runtime_arn,
                    agent_id.as_deref(),
                    &working,
                    &outpost_id,
                ) {
                    Ok(resp) => json!({
                        "success": true,
                        "status": resp.status,
                        "data": resp.to_bridge_data(),
                    }),
                    Err(e) => e.to_json_value(),
                },
            },
        };
        let _ = tx.send(BridgeEvent::Reply { id, value });
    });
}

enum PumpAct {
    Reply(Value, Value),
    Emit(String, Value),
    Nothing,
}

fn handle_bridge_event(ev: BridgeEvent, webview: &webkit6::WebView, state: &Rc<RefCell<AppState>>) {
    match ev {
        BridgeEvent::Reply { id, value } => reply(webview, &id, value),
        BridgeEvent::Ws { prefix, gen, event } => {
            let act = {
                let mut st = state.borrow_mut();
                let Some(slot) = st.ws_slots.get_mut(&prefix) else { return };
                if slot.gen != gen {
                    return;
                }
                match event {
                    sncs_ws::SocketEvent::Open => {
                        slot.open.store(true, Ordering::SeqCst);
                        match slot.pending_id.take() {
                            Some(id) => PumpAct::Reply(id, json!({"success": true})),
                            None => PumpAct::Nothing,
                        }
                    }
                    sncs_ws::SocketEvent::ConnectFailed(e) => {
                        slot.open.store(false, Ordering::SeqCst);
                        match slot.pending_id.take() {
                            Some(id) => PumpAct::Reply(id, json!({"success": false, "error": e})),
                            None => PumpAct::Nothing,
                        }
                    }
                    sncs_ws::SocketEvent::Message(body) => {
                        PumpAct::Emit(format!("{prefix}-message"), json!([body]))
                    }
                    sncs_ws::SocketEvent::Error(e) => {
                        PumpAct::Emit(format!("{prefix}-error"), json!([{"error": e}]))
                    }
                    sncs_ws::SocketEvent::Close { code, reason, missed_pongs, idle_ms } => {
                        slot.open.store(false, Ordering::SeqCst);
                        let mut obj = json!({"code": code, "reason": reason});
                        if let Some(mp) = missed_pongs {
                            obj["missedPongs"] = json!(mp);
                        }
                        if let Some(ms) = idle_ms {
                            obj["idleMs"] = json!(ms);
                        }
                        PumpAct::Emit(format!("{prefix}-close-event"), json!([obj]))
                    }
                }
            };
            match act {
                PumpAct::Reply(id, value) => reply(webview, &id, value),
                PumpAct::Emit(channel, args) => emit(webview, &channel, args),
                PumpAct::Nothing => {}
            }
        }
    }
}

fn allowed_folders(st: &AppState) -> Vec<PathBuf> {
    localfs::fetch_allowed_folders(&st.cfg.outpost_url(), &st.instance_token).unwrap_or_default()
}

fn list_local_folder(args: &Value, st: &AppState) -> Value {
    let folders = allowed_folders(st);
    let req_path = args.get(0).and_then(|v| v.get("path")).and_then(|v| v.as_str()).map(str::trim);
    let Some(path_str) = req_path.filter(|s| !s.is_empty()) else {
        return json!({"allowed_folders": folders.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>()});
    };
    if path_str.contains('\0') {
        return json!({"error": "Path contains null bytes"});
    }
    match localfs::list_dir(&PathBuf::from(path_str), &folders) {
        Ok(entries) => json!({
            "path": path_str,
            "entries": entries.iter().map(|e| json!({
                "name": e.name, "type": if e.is_dir { "directory" } else { "file" }, "path": e.path
            })).collect::<Vec<_>>()
        }),
        Err(e) => json!({"error": e}),
    }
}

fn read_local_file(args: &Value, st: &AppState) -> Value {
    let folders = allowed_folders(st);
    let Some(path_str) = args.get(0).and_then(|v| v.get("path")).and_then(|v| v.as_str()) else {
        return json!({"error": "Invalid path"});
    };
    let encoding = args.get(0).and_then(|v| v.get("encoding")).and_then(|v| v.as_str()).unwrap_or("utf-8");
    // Official limit: 4 MB.
    match localfs::read_file_limited(&PathBuf::from(path_str), &folders, 4 * 1024 * 1024) {
        Ok(bytes) => {
            if encoding == "base64" {
                json!({"content": localfs::base64_encode(&bytes), "encoding": "base64"})
            } else {
                json!({"content": String::from_utf8_lossy(&bytes), "encoding": "utf-8"})
            }
        }
        Err(e) => json!({"error": e}),
    }
}

fn start_folder_picker(webview: &webkit6::WebView, window: &gtk4::ApplicationWindow, id: Value, _channel: &str) {
    let dialog = gtk4::FileDialog::new();
    dialog.set_title("Select a folder to grant AWS Quick access");
    let webview = webview.clone();
    dialog.select_folder(Some(window), gtk4::gio::Cancellable::NONE, move |result| {
        let value = match result {
            Ok(file) => file.path().map(|p| json!(p.to_string_lossy())).unwrap_or(Value::Null),
            Err(_) => Value::Null,
        };
        reply(&webview, &id, value);
    });
}

/// Mirror of the official `quick-suite-auth` flow: cookie-seeded auth
/// window on spaceneedle, poll `#mbtc`, keep the token in memory only
/// (the helper owns the durable session). `reply_id=None` from the
/// header-bar button.
fn start_auth_flow(
    webview: &webkit6::WebView,
    parent: &gtk4::ApplicationWindow,
    state: &Rc<RefCell<AppState>>,
    reply_id: Option<Value>,
) {
    let stage_beta = auth::stage_is_beta_from_env();
    let auth_url = auth::auth_url(stage_beta);
    let base_url = format!(
        "https://spaceneedle-{}.amazon.com/",
        if stage_beta { "beta" } else { "alpha" }
    );

    let dialog = gtk4::Window::builder()
        .title("Sign in to AWS Quick")
        .default_width(800)
        .default_height(700)
        .transient_for(parent)
        .build();
    let auth_view = webkit6::WebView::new();
    dialog.set_child(Some(&auth_view));
    dialog.present();

    // 1) land on the amazon.com domain so cookies can be set, 2) inject
    // app-context cookies, 3) load the mobile auth page.
    let cookie_script = auth::cookie_injection_script(APP_VERSION);
    auth_view.connect_load_changed({
        let auth_url = auth_url.clone();
        let seeded = Rc::new(std::cell::Cell::new(false));
        move |view, event| {
            if event == webkit6::LoadEvent::Finished && !seeded.get() {
                seeded.set(true);
                let v = view.clone();
                let v2 = v.clone();
                let url = auth_url.clone();
                v.evaluate_javascript(&cookie_script, None, None, None::<&gtk4::gio::Cancellable>, move |_| {
                    v2.load_uri(&url);
                });
            }
        }
    });
    auth_view.load_uri(&base_url);

    // Poll for #mbtc until it appears or the user closes the window.
    let deadline = std::time::Instant::now() + Duration::from_secs(600);
    let done: Rc<RefCell<bool>> = Rc::new(RefCell::new(false));
    let source_id = gtk4::glib::timeout_add_local(Duration::from_millis(700), {
        let auth_view = auth_view.clone();
        let dialog = dialog.clone();
        let state = state.clone();
        let webview = webview.clone();
        let done = done.clone();
        let reply_id = reply_id.clone();
        move || {
            if *done.borrow() || std::time::Instant::now() > deadline {
                return gtk4::glib::ControlFlow::Break;
            }
            let auth_view = auth_view.clone();
            let dialog = dialog.clone();
            let state = state.clone();
            let webview = webview.clone();
            let done = done.clone();
            let reply_id = reply_id.clone();
            auth_view.evaluate_javascript(auth::MBTC_EXTRACTION_SCRIPT, None, None, None::<&gtk4::gio::Cancellable>, move |result| {
                if let Ok(value) = result {
                    if let Some(found) = auth::parse_mbtc_result(Some(&value.to_string())) {
                        state.borrow_mut().mbtc = Some(found);
                        *done.borrow_mut() = true;
                        dialog.close();
                        if let Some(id) = &reply_id {
                            reply(&webview, id, json!({"success": true}));
                        }
                        emit(&webview, "ports-updated", json!([serde_json::json!({})]));
                    }
                }
            });
            gtk4::glib::ControlFlow::Continue
        }
    });
    let _ = source_id;

    dialog.connect_close_request({
        let done = done.clone();
        let webview = webview.clone();
        let reply_id = reply_id.clone();
        move |_| {
            if !*done.borrow() {
                if let Some(id) = &reply_id {
                    reply(&webview, id, json!({"success": false, "error": "Authentication window closed"}));
                }
            }
            gtk4::glib::Propagation::Proceed
        }
    });
}
