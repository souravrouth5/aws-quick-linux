//! Instance-token generation. Official app: `crypto.randomBytes(32)` hex
//! (64 lowercase hex chars), passed to the helper on stdin, never in env.
//! On Linux we read `/dev/urandom` directly — no extra dependency.

use std::fs::File;
use std::io::Read;

pub fn generate_instance_token() -> Result<String, std::io::Error> {
    let mut buf = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(hex(&buf))
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

pub fn is_valid_instance_token(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_shape() {
        let t = generate_instance_token().unwrap();
        assert_eq!(t.len(), 64);
        assert!(is_valid_instance_token(&t));
        assert!(!is_valid_instance_token("ABC"));
        assert!(!is_valid_instance_token(&"A".repeat(64)));
    }
    #[test]
    fn tokens_differ() {
        assert_ne!(generate_instance_token().unwrap(), generate_instance_token().unwrap());
    }
}
