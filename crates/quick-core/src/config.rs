//! Paths and constants, mirroring `paths.js` / `config.js` /
//! `cloudRuntime.js` from the official main process.

use std::path::PathBuf;

/// Fixed outpost port in cloud mode (`QUICKWORK_OUTPOST_PORT` default).
pub const OUTPOST_PORT: u16 = 8780;
/// Hypervisor/agent WS port in legacy desktop mode.
pub const AGENT_WS_PORT: u16 = 8770;
pub const ASSET_PORT: u16 = 8766;
pub const SANDBOX_PORT: u16 = 8768;

#[derive(Debug, Clone)]
pub struct Config {
    pub outpost_port: u16,
    /// Base data dir. Official app: `$QUICKWORK_BASE` or `~/.quickwork`.
    pub base_dir: PathBuf,
    /// Profile root. Official app: `$QUICKWORK_ROOT` or the base dir.
    pub root_dir: PathBuf,
    /// Directory holding the extracted Linux data root
    /// (`~/.local/share/aws-quick-linux`): renderer/, agent/, preload.js.
    pub data_dir: PathBuf,
    /// Region used when a host carries none (mirrors nook-auth fallback).
    pub default_region: String,
}

impl Config {
    pub fn from_env() -> Self {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let base_dir = env_path("QUICKWORK_BASE").unwrap_or_else(|| home.join(".quickwork"));
        let root_dir = {
            let r = env_path("QUICKWORK_ROOT").unwrap_or_else(|| base_dir.clone());
            if r == PathBuf::from("~") {
                home.clone()
            } else if let Ok(s) = r.to_str().map(|s| s.to_string()).ok_or(()) {
                if let Some(rest) = s.strip_prefix("~/") {
                    home.join(rest)
                } else {
                    r
                }
            } else {
                r
            }
        };
        let data_dir = env_path("AWS_QUICK_LINUX_HOME").unwrap_or_else(|| {
            let xdg = std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local/share"));
            xdg.join("aws-quick-linux")
        });
        let outpost_port = std::env::var("QUICKWORK_OUTPOST_PORT")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(OUTPOST_PORT);
        Config {
            outpost_port,
            base_dir,
            root_dir,
            data_dir,
            default_region: "us-west-2".into(),
        }
    }

    pub fn outpost_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.outpost_port)
    }
    pub fn renderer_index(&self) -> PathBuf {
        self.data_dir.join("renderer/index.html")
    }
    pub fn renderer_dir(&self) -> PathBuf {
        self.data_dir.join("renderer")
    }
    pub fn preload_js(&self) -> PathBuf {
        self.data_dir.join("preload.js")
    }
    /// Extracted helper tree root; contains `quickwork-agent.exe`.
    pub fn agent_dir(&self) -> PathBuf {
        self.data_dir.join("agent")
    }
    pub fn agent_exe(&self) -> PathBuf {
        self.agent_dir().join("quickwork-agent.exe")
    }
    pub fn agent_native(&self) -> PathBuf {
        self.agent_dir().join("quickwork-agent")
    }
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var(key).ok().filter(|v| !v.trim().is_empty()).map(PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn defaults_are_official_ports() {
        std::env::remove_var("QUICKWORK_OUTPOST_PORT");
        let c = Config::from_env();
        assert_eq!(c.outpost_port, 8780);
        assert!(c.outpost_url().ends_with(":8780"));
        assert!(c.renderer_index().ends_with("renderer/index.html"));
    }
}
