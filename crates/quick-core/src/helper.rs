//! Local helper ("outpost") supervision, mirroring `agent-bridge.js`:
//! spawn with an allowlisted environment, pipe the instance token to the
//! child's stdin, parse `OUTPOST_PORT:` / `LEP_PORT:` stdout announcements
//! (swallowing `OUTPOST_TOKEN:`), poll `/health`, restart with backoff.
//!
//! On Linux the official helper has no native build, so the child command
//! is either a native `quickwork-agent` (if one ever appears) or
//! `wine quickwork-agent.exe` — same strategy as the known unofficial port.

use crate::Config;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Env keys forwarded to the helper, from `getProductionEnv`'s allowlist
/// (Linux-relevant subset). Everything else is dropped, like the original.
pub const ALLOWED_ENV_KEYS: &[&str] = &[
    "HOME", "PATH", "SHELL", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "DISPLAY",
    "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "SSH_AUTH_SOCK", "XDG_DATA_HOME",
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "AWS_CA_BUNDLE",
    "APP_VERSION", "GIT_COMMIT", "QUICKWORK_BUILD_STAGE", "APP_CHANNEL",
    "QUICKWORK_PROFILES_ENABLED", "QUICKWORK_SOCIAL_LOGIN_DISABLED", "QUICKWORK_LEP_ENABLED",
    "QUICKWORK_ROOT", "QUICKWORK_BASE", "QUICKWORK_USER_DATA_DIR", "HYPERVISOR_PORT",
    "QUICKWORK_AGENT_PORT", "ASSET_PORT", "QUICKWORK_SANDBOX_PORT", "QUICKWORK_VITE_PORT",
    "QUICKWORK_CLOUD_MODE", "QUICKWORK_AGENT_RUNTIME_ARN_OVERRIDE", "QUICKWORK_OUTPOST_PORT",
    "QUICKWORK_SNCS_ACCOUNT_ID", "QUICKWORK_PROFILE_STAGE", "ORIGINAL_XDG_CURRENT_DESKTOP",
    // Wine (for the Windows helper on Linux)
    "WINEPREFIX", "WINEARCH", "WINEDLLOVERRIDES", "WINEDEBUG", "WINEESYNC", "WINEFSYNC",
];

pub fn filtered_env() -> Vec<(String, String)> {
    ALLOWED_ENV_KEYS
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
        .collect()
}

/// The argv used to launch the outpost, mirroring `startProduction` cloud mode.
#[derive(Debug, Clone, PartialEq)]
pub struct HelperCommand {
    pub program: String,
    pub args: Vec<String>,
    /// `wine` when the .exe is run under Wine; empty for a native binary.
    pub via_wine: bool,
}

/// Decide how to run the helper for this install.
/// Precedence: native binary > `AWS_QUICK_HELPER_CMD` override > Wine .exe.
pub fn resolve_helper_command(cfg: &Config) -> Option<HelperCommand> {
    if cfg.agent_native().exists() {
        return Some(HelperCommand {
            program: cfg.agent_native().to_string_lossy().into_owned(),
            args: outpost_args(cfg),
            via_wine: false,
        });
    }
    if let Ok(cmd) = std::env::var("AWS_QUICK_HELPER_CMD") {
        if !cmd.trim().is_empty() {
            let mut it = cmd.split_whitespace();
            let program = it.next()?.to_string();
            let mut args: Vec<String> = it.map(str::to_string).collect();
            args.extend(outpost_args(cfg));
            return Some(HelperCommand { program, args, via_wine: false });
        }
    }
    if cfg.agent_exe().exists() {
        return Some(HelperCommand {
            program: wine_program(),
            args: {
                let mut a = vec![cfg.agent_exe().to_string_lossy().into_owned()];
                a.extend(outpost_args(cfg));
                a
            },
            via_wine: true,
        });
    }
    None
}

/// Wine prefix used by the helper (`WINEPREFIX`, else `~/.wine`).
pub fn wine_prefix_dir() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("WINEPREFIX") {
        if !p.trim().is_empty() {
            return std::path::PathBuf::from(p);
        }
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    std::path::PathBuf::from(home).join(".wine")
}

/// The helper needs the bundled native `ucrtbase.dll` (Wine 9's builtin lacks
/// `crealf`). `WINEDLLOVERRIDES=ucrtbase=n` is inherited by child processes the
/// helper spawns — notably `winebrowser.exe`, which opens the sign-in URL in
/// the Linux browser. With the native override active, those children cannot
/// fall back to Wine's builtin ucrtbase (and every Wine DLL imports it), so
/// `winebrowser.exe` died on startup with "import_dll ... not found" and the
/// helper's `os.startfile(url)` silently did nothing. Installing the same
/// native DLL into the prefix's `system32` makes it visible to every Wine
/// process. Best-effort; returns true when the target already matches.
pub fn ensure_wine_ucrtbase(agent_dir: &std::path::Path) -> bool {
    let Ok(bytes) = std::fs::read(agent_dir.join("ucrtbase.dll")) else {
        return false;
    };
    let dst = wine_prefix_dir().join("drive_c/windows/system32/ucrtbase.dll");
    if std::fs::read(&dst).map(|cur| cur == bytes).unwrap_or(false) {
        return true;
    }
    if let Some(parent) = dst.parent() {
        if std::fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    let backup = dst.with_extension("dll.wine-backup");
    if !backup.exists() && dst.exists() {
        let _ = std::fs::copy(&dst, &backup);
    }
    if let Err(e) = std::fs::write(&dst, &bytes) {
        eprintln!(
            "[aws-quick-linux] could not install native ucrtbase.dll into Wine prefix ({}): {e}",
            dst.display()
        );
        return false;
    }
    true
}

/// Locate the Wine binary. Ubuntu's `wine64` package ships
/// `/usr/lib/wine/wine64` with no `/usr/bin/wine` (the `wine` metapackage
/// adds that wrapper), so check PATH first and fall back to the lib path.
/// `AWS_QUICK_WINE` overrides both.
pub fn wine_program() -> String {
    if let Ok(w) = std::env::var("AWS_QUICK_WINE") {
        if !w.trim().is_empty() {
            return w;
        }
    }
    // Prefer the 64-bit loader directly. /usr/bin/wine on Debian/Ubuntu is a
    // wrapper that exports WINELOADER; under Wine 9.0 that makes the helper's
    // Windows Python die in init_sys_streams ("WinError 6: Invalid handle").
    for cand in ["/usr/lib/wine/wine64", "/usr/lib/wine/wine"] {
        if std::path::Path::new(cand).exists() {
            return cand.into();
        }
    }
    "wine".into()
}

pub fn outpost_args(cfg: &Config) -> Vec<String> {
    vec![
        "--outpost-only".into(),
        "--manifest".into(),
        "desktop".into(),
        "--port".into(),
        cfg.outpost_port.to_string(),
    ]
}

/// Environment handed to the helper: allowlist + the values the official
/// main process seeds before spawn. The instance token is *not* here.
pub fn helper_env(cfg: &Config) -> Vec<(String, String)> {
    let mut env = filtered_env();
    let set = |env: &mut Vec<(String, String)>, k: &str, v: String| {
        env.retain(|(ek, _)| ek != k);
        env.push((k.to_string(), v));
    };
    set(&mut env, "QUICKWORK_CLOUD_MODE", "1".into());
    set(&mut env, "QUICKWORK_OUTPOST_PORT", cfg.outpost_port.to_string());
    set(&mut env, "QUICKWORK_BUILD_STAGE", "prod".into());
    set(&mut env, "APP_CHANNEL", "prod".into());
    set(&mut env, "QUICKWORK_BASE", cfg.base_dir.to_string_lossy().into_owned());
    set(&mut env, "PYTHONUNBUFFERED", "1".into());
    set(&mut env, "PYTHONUTF8", "1".into());
    if !env.iter().any(|(k, _)| k == "WINEDEBUG") {
        set(&mut env, "WINEDEBUG", "-all".into());
    }
    env
}

#[derive(Debug, Clone, PartialEq)]
pub enum Announcement {
    OutpostPort(u16),
    LepPort(u16),
    /// Token echo line — must be swallowed, never logged (official behaviour).
    TokenLine,
    Other(String),
}

pub fn parse_announcement(line: &str) -> Announcement {
    let line = line.trim();
    if let Some(v) = line.strip_prefix("OUTPOST_PORT:") {
        if let Ok(p) = v.trim().parse() {
            return Announcement::OutpostPort(p);
        }
    }
    if let Some(v) = line.strip_prefix("LEP_PORT:") {
        if let Ok(p) = v.trim().parse::<u16>() {
            if p >= 1 {
                return Announcement::LepPort(p);
            }
        }
    }
    if line.starts_with("OUTPOST_TOKEN:") {
        return Announcement::TokenLine;
    }
    Announcement::Other(line.to_string())
}

pub struct Helper {
    child: Child,
    pub outpost_port: u16,
    pub lep_port: Option<u16>,
    lines: Receiver<String>,
}

impl Helper {
    pub fn spawn(cmd: &HelperCommand, cfg: &Config, instance_token: &str) -> std::io::Result<Helper> {
        let mut command = if cmd.via_wine {
            // Wine's Windows Python requires stdout and stderr to be the same
            // handle: separate pipes fail init_sys_streams with WinError 6.
            // Merge stderr into the piped stdout in a shell before exec.
            let mut c = Command::new("sh");
            c.arg("-c")
                .arg("exec \"$@\" 2>&1")
                .arg("sh")
                .arg(&cmd.program)
                .args(&cmd.args);
            c
        } else {
            let mut c = Command::new(&cmd.program);
            c.args(&cmd.args);
            c
        };
        let mut env = helper_env(cfg);
        if cmd.via_wine {
            let _ = ensure_wine_ucrtbase(&cfg.agent_dir());
            // Use the helper's bundled native ucrtbase.dll (copied next to the
            // exe by extract-installer.sh): Wine 9.0's builtin ucrtbase lacks
            // crealf, which the helper's imports need.
            let existing = env
                .iter()
                .find(|(k, _)| k == "WINEDLLOVERRIDES")
                .map(|(_, v)| v.clone());
            let merged = match existing {
                Some(v) if v.contains("ucrtbase") => v,
                Some(v) => format!("{v};ucrtbase=n"),
                None => "ucrtbase=n".to_string(),
            };
            env.retain(|(k, _)| k != "WINEDLLOVERRIDES");
            env.push(("WINEDLLOVERRIDES".into(), merged));
        }
        if std::env::var("AWS_QUICK_DEBUG").map(|v| v == "1").unwrap_or(false) {
            let shown: Vec<_> = env
                .iter()
                .map(|(k, v)| {
                    let secret = k.contains("TOKEN") || k.contains("SECRET") || k.contains("KEY");
                    (k.clone(), if secret { "<redacted>".to_string() } else { v.clone() })
                })
                .collect();
            eprintln!("[helper-spawn] program={} args={:?} env={shown:?}", cmd.program, cmd.args);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(if cmd.via_wine { Stdio::null() } else { Stdio::inherit() })
            .env_clear()
            .envs(env.into_iter());
        let mut child = command.spawn()?;
        // Pipe the token on stdin like AgentBridge.pipeToken(): one line, then
        // close stdin (EOF).
        if let Some(mut stdin) = child.stdin.take() {
            let _ = writeln!(stdin, "{instance_token}");
            let _ = stdin.flush();
        }
        let stdout = child.stdout.take().expect("stdout piped");
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            // Read raw bytes: Wine's Windows Python emits cp1252/console bytes
            // that aren't valid UTF-8; `lines()` would error and drop the pipe.
            let mut reader = BufReader::new(stdout);
            let mut buf = Vec::new();
            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        while matches!(buf.last(), Some(&b'\n') | Some(&b'\r')) {
                            buf.pop();
                        }
                        let line = String::from_utf8_lossy(&buf).into_owned();
                        if tx.send(line).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(Helper { child, outpost_port: cfg.outpost_port, lep_port: None, lines: rx })
    }

    /// Wait (up to `timeout`) for `OUTPOST_PORT:`; returns lines seen.
    pub fn wait_for_port(&mut self, timeout: Duration) -> Result<Vec<String>, RecvTimeoutError> {
        let deadline = Instant::now() + timeout;
        let mut seen = Vec::new();
        loop {
            let remain = deadline.checked_duration_since(Instant::now()).unwrap_or(Duration::ZERO);
            if remain.is_zero() {
                return Err(RecvTimeoutError::Timeout);
            }
            match self.lines.recv_timeout(remain) {
                Ok(line) => match parse_announcement(&line) {
                    Announcement::OutpostPort(p) => {
                        self.outpost_port = p;
                        seen.push(format!("OUTPOST_PORT:{p}"));
                        return Ok(seen);
                    }
                    Announcement::LepPort(p) => self.lep_port = Some(p),
                    Announcement::TokenLine => {} // swallow
                    Announcement::Other(l) => seen.push(l),
                },
                Err(e) => return Err(e),
            }
        }
    }

    pub fn poll_more(&mut self) {
        let debug = std::env::var("AWS_QUICK_DEBUG").map(|v| v == "1").unwrap_or(false);
        while let Ok(line) = self.lines.try_recv() {
            if debug {
                eprintln!("[helper] {line}");
            }
            match parse_announcement(&line) {
                Announcement::LepPort(p) => self.lep_port = Some(p),
                Announcement::OutpostPort(p) => self.outpost_port = p,
                _ => {}
            }
        }
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }

    /// Poll `GET {outpost}/health` with the bearer token until ok or timeout.
    pub fn wait_healthy(&self, cfg: &Config, instance_token: &str, timeout: Duration) -> bool {
        wait_healthy(cfg, instance_token, timeout)
    }

    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Poll `GET {outpost}/health` with the bearer token until ok or timeout.
/// Free function so the GUI can probe from a background thread without
/// holding the `Helper`.
pub fn wait_healthy(cfg: &Config, instance_token: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let url = format!("{}/health", cfg.outpost_url());
        let ok = ureq::get(&url)
            .set("Authorization", &format!("Bearer {instance_token}"))
            .timeout(Duration::from_secs(2))
            .call()
            .map(|_| true)
            .unwrap_or(false);
        if ok {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_announcements() {
        assert_eq!(parse_announcement("OUTPOST_PORT: 8780"), Announcement::OutpostPort(8780));
        assert_eq!(parse_announcement("LEP_PORT:54321"), Announcement::LepPort(54321));
        assert_eq!(parse_announcement("LEP_PORT:0"), Announcement::Other("LEP_PORT:0".into()));
        assert_eq!(parse_announcement("OUTPOST_TOKEN:deadbeef"), Announcement::TokenLine);
        assert_eq!(parse_announcement("hello"), Announcement::Other("hello".into()));
    }
    #[test]
    fn outpost_args_match_official() {
        let cfg = Config::from_env();
        assert_eq!(
            outpost_args(&cfg),
            vec!["--outpost-only", "--manifest", "desktop", "--port", &cfg.outpost_port.to_string()]
        );
    }
    #[test]
    fn env_never_contains_token_and_drops_secrets() {
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "nope");
        std::env::set_var("HOME", "/home/test");
        let cfg = Config::from_env();
        let env = helper_env(&cfg);
        assert!(env.iter().all(|(k, _)| k != "AWS_SECRET_ACCESS_KEY"));
        assert!(env.iter().any(|(k, v)| k == "QUICKWORK_CLOUD_MODE" && v == "1"));
        assert!(env.iter().any(|(k, v)| k == "QUICKWORK_OUTPOST_PORT" && v == "8780"));
        std::env::remove_var("AWS_SECRET_ACCESS_KEY");
    }
    #[test]
    fn wine_program_override_and_env_default() {
        std::env::remove_var("AWS_QUICK_WINE");
        assert!(!wine_program().is_empty());
        std::env::set_var("AWS_QUICK_WINE", "/custom/wine");
        assert_eq!(wine_program(), "/custom/wine");
        std::env::remove_var("AWS_QUICK_WINE");
    }
    #[test]
    fn wine_debug_defaults_off() {
        std::env::remove_var("WINEDEBUG");
        let env = helper_env(&Config::from_env());
        assert!(env.iter().any(|(k, v)| k == "WINEDEBUG" && v == "-all"));
    }
    #[test]
    fn installs_native_ucrtbase_into_wine_prefix() {
        let base = std::env::temp_dir().join(format!("qw-ucrt-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let agent = base.join("agent");
        std::fs::create_dir_all(&agent).unwrap();
        std::fs::write(agent.join("ucrtbase.dll"), b"native-ucrt").unwrap();
        let prefix = base.join("prefix");
        let sys32 = prefix.join("drive_c/windows/system32");
        std::fs::create_dir_all(&sys32).unwrap();
        std::fs::write(sys32.join("ucrtbase.dll"), b"builtin-ucrt").unwrap();
        let old = std::env::var_os("WINEPREFIX");
        std::env::set_var("WINEPREFIX", &prefix);
        assert!(ensure_wine_ucrtbase(&agent));
        assert_eq!(std::fs::read(sys32.join("ucrtbase.dll")).unwrap(), b"native-ucrt");
        assert_eq!(std::fs::read(sys32.join("ucrtbase.dll.wine-backup")).unwrap(), b"builtin-ucrt");
        assert!(ensure_wine_ucrtbase(&agent));
        assert_eq!(std::fs::read(sys32.join("ucrtbase.dll.wine-backup")).unwrap(), b"builtin-ucrt");
        match old {
            Some(v) => std::env::set_var("WINEPREFIX", v),
            None => std::env::remove_var("WINEPREFIX"),
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
