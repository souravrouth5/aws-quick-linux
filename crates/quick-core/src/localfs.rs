//! Local-folder access for the `list-local-folder` / `read-local-file` /
//! `check-path` channels. The official app enforces the helper's
//! `/allowed-folders` list; we mirror that: reads are allowed only inside
//! an allowed folder (canonicalised, symlink-safe).

use serde::Serialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct DirEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: Option<u64>,
}

pub fn canonical(p: &Path) -> Option<PathBuf> {
    p.canonicalize().ok()
}

/// True if `path` is inside (or equal to) any allowed folder.
pub fn is_allowed(path: &Path, allowed_folders: &[PathBuf]) -> bool {
    let Some(canon) = canonical(path) else { return false };
    allowed_folders.iter().any(|f| {
        canonical(f).map(|a| canon.starts_with(&a)).unwrap_or(false)
    })
}

pub fn list_dir(path: &Path, allowed_folders: &[PathBuf]) -> Result<Vec<DirEntry>, String> {
    if !is_allowed(path, allowed_folders) {
        return Err("path_not_allowed".into());
    }
    let mut out = Vec::new();
    let rd = std::fs::read_dir(path).map_err(|e| e.to_string())?;
    for ent in rd.flatten() {
        let p = ent.path();
        let md = ent.metadata().ok();
        out.push(DirEntry {
            name: ent.file_name().to_string_lossy().into_owned(),
            path: p.to_string_lossy().into_owned(),
            is_dir: md.as_ref().map(|m| m.is_dir()).unwrap_or(false),
            size: md.as_ref().and_then(|m| (!m.is_dir()).then(|| m.len())),
        });
    }
    out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then(a.name.cmp(&b.name)));
    Ok(out)
}

pub fn read_file_limited(path: &Path, allowed_folders: &[PathBuf], max_bytes: usize) -> Result<Vec<u8>, String> {
    if !is_allowed(path, allowed_folders) {
        return Err("path_not_allowed".into());
    }
    let data = std::fs::read(path).map_err(|e| e.to_string())?;
    if data.len() > max_bytes {
        return Err("file_too_large".into());
    }
    Ok(data)
}

/// Fetch `{folders:[...]}` from the helper (`/allowed-folders`, bearer auth),
/// mirroring read-local-file/list-local-folder in the official main.
pub fn fetch_allowed_folders(outpost_url: &str, instance_token: &str) -> Result<Vec<PathBuf>, String> {
    let url = format!("{}/allowed-folders", outpost_url.trim_end_matches('/'));
    let resp = ureq::get(&url)
        .set("Authorization", &format!("Bearer {instance_token}"))
        .call()
        .map_err(|e| e.to_string())?;
    let body: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
    let folders = body
        .get("folders")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(PathBuf::from)).collect())
        .unwrap_or_default();
    Ok(folders)
}

/// Base64 encode (for read-local-file `encoding:"base64"` replies).
pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn allowed684() {
        let dir = std::env::temp_dir().join("aws-quick-core-test-allowed");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("sub/a.txt"), b"hello").unwrap();
        let allowed = vec![dir.clone()];
        assert!(is_allowed(&dir.join("sub/a.txt"), &allowed));
        assert!(!is_allowed(Path::new("/etc/hosts"), &allowed));
        assert!(!is_allowed(&dir.join("../outside"), &allowed));
        let entries = list_dir(&dir.join("sub"), &allowed).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "a.txt");
        assert_eq!(read_file_limited(&dir.join("sub/a.txt"), &allowed, 100).unwrap(), b"hello");
        assert!(read_file_limited(&dir.join("sub/a.txt"), &allowed, 2).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test]
    fn base64_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"hello"), "aGVsbG8=");
    }
}
