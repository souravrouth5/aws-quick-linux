//! Minimal RFC 6455 WebSocket client over TCP (`ws://`) or rustls TLS
//! (`wss://`). Enough for the Gateway bidi socket: masked client frames,
//! fragmented-message reassembly, ping/pong and close frames.
//!
//! TLS trust = webpki-roots plus the system PEM bundle (`SSL_CERT_FILE`
//! or the usual distro paths) so corporate/test roots keep working.

use crate::util::random_bytes;
use base64::Engine;
use rustls::{ClientConfig, ClientConnection, OwnedTrustAnchor, RootCertStore, ServerName};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BINARY: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xa;

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub opcode: u8,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll {
    Frame,
    Timeout,
    Closed,
}

enum Parsed {
    Frame(Frame),
    Consumed,
    NeedMore,
}

#[derive(Debug)]
pub struct WsConn {
    stream: TcpStream,
    tls: Option<ClientConnection>,
    rxbuf: Vec<u8>,
    frag: Option<(u8, Vec<u8>)>,
}

/// Shared rustls client config: webpki roots plus system/test PEM bundles
/// (`SSL_CERT_FILE`, `SSL_CERT_DIR`). Also used by the HTTP clients so
/// corporate roots work everywhere.
pub(crate) fn tls_client_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.add_trust_anchors(webpki_roots::TLS_SERVER_ROOTS.iter().map(|ta| {
                OwnedTrustAnchor::from_subject_spki_name_constraints(ta.subject, ta.spki, ta.name_constraints)
            }));
            let mut paths: Vec<String> = Vec::new();
            if let Ok(p) = std::env::var("SSL_CERT_FILE") {
                if !p.trim().is_empty() {
                    paths.push(p);
                }
            }
            if let Ok(p) = std::env::var("SSL_CERT_DIR") {
                if !p.trim().is_empty() {
                    for f in std::fs::read_dir(p).into_iter().flatten().flatten() {
                        if let Some(s) = f.path().to_str() {
                            paths.push(s.to_string());
                        }
                    }
                }
            }
            for p in [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/etc/ssl/cert.pem",
            ] {
                paths.push(p.to_string());
            }
            paths.sort();
            paths.dedup();
            for p in paths {
                if let Ok(pem) = std::fs::read_to_string(&p) {
                    for der in crate::util::pem_certificates(&pem) {
                        let _ = roots.add(&rustls::Certificate(der));
                    }
                }
            }
            // Deterministic test CA (self-signed, generated for this repo) so
            // parallel TLS tests never race on SSL_CERT_FILE.
            #[cfg(test)]
            for der in crate::util::pem_certificates(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testdata/tls/ca.pem"
            ))) {
                let _ = roots.add(&rustls::Certificate(der));
            }
            let cfg = ClientConfig::builder()
                .with_safe_defaults()
                .with_root_certificates(roots)
                .with_no_client_auth();
            Arc::new(cfg)
        })
        .clone()
}

fn find_crlfcrlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

impl WsConn {
    /// Perform TCP + optional TLS + WebSocket HTTP upgrade within `timeout`.
    pub fn connect(url: &str, headers: &[(String, String)], timeout: Duration) -> Result<WsConn, String> {
        let parsed = url::Url::parse(url).map_err(|e| format!("invalid URL: {e}"))?;
        let is_tls = match parsed.scheme() {
            "wss" => true,
            "ws" => false,
            _ => return Err("only wss:// URLs are allowed".into()),
        };
        let host = parsed.host_str().ok_or("URL has no host")?.to_string();
        let port = parsed.port_or_known_default().ok_or("URL has no port")?;
        let deadline = Instant::now() + timeout;

        let addrs: Vec<_> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| format!("dns: {e}"))?
            .collect();
        if addrs.is_empty() {
            return Err("dns: no addresses".into());
        }
        let mut stream = None;
        let mut last_err = String::from("connect failed");
        for addr in addrs {
            let now = Instant::now();
            if now >= deadline {
                return Err("connection timeout".into());
            }
            match TcpStream::connect_timeout(&addr, deadline.saturating_duration_since(now)) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        let stream = stream.ok_or(last_err)?;
        let _ = stream.set_nodelay(true);

        let mut conn = WsConn { stream, tls: None, rxbuf: Vec::new(), frag: None };
        if is_tls {
            let cfg = tls_client_config();
            let sn = ServerName::try_from(host.as_str()).map_err(|_| "invalid TLS server name")?;
            let tls = ClientConnection::new(cfg, sn).map_err(|e| format!("tls init: {e}"))?;
            conn.tls = Some(tls);
            conn.tls_handshake(deadline)?;
        }

        // HTTP/1.1 upgrade request.
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        let host_header = match parsed.port() {
            Some(p) if !((is_tls && p == 443) || (!is_tls && p == 80)) => format!("{host}:{p}"),
            _ => host.clone(),
        };
        let mut key_bytes = [0u8; 16];
        random_bytes(&mut key_bytes);
        let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
        );
        for (name, value) in headers {
            let lname = name.trim().to_ascii_lowercase();
            if matches!(
                lname.as_str(),
                "host" | "upgrade" | "connection" | "sec-websocket-key" | "sec-websocket-version" | "sec-websocket-extensions" | "content-length"
            ) {
                continue;
            }
            if name.contains(['\r', '\n', ':']) || value.contains(['\r', '\n']) {
                continue;
            }
            req.push_str(&format!("{}: {}\r\n", name.trim(), value.trim()));
        }
        req.push_str("\r\n");
        conn.write_raw(req.as_bytes())?;

        // Read response headers; keep any bytes after \r\n\r\n for frames.
        let header_end = loop {
            if let Some(pos) = find_crlfcrlf(&conn.rxbuf) {
                break pos + 4;
            }
            if conn.rxbuf.len() > 64 * 1024 {
                return Err("handshake response too large".into());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("handshake timeout".into());
            }
            let wait = (deadline - now).min(Duration::from_millis(200));
            let data = conn.pump_read(wait)?;
            if !data {
                continue;
            }
        };
        let head = String::from_utf8_lossy(&conn.rxbuf[..header_end]).into_owned();
        conn.rxbuf.drain(..header_end);
        let first = head.split("\r\n").next().unwrap_or("");
        let mut parts = first.split_whitespace();
        let _ver = parts.next().unwrap_or("");
        let status = parts.next().unwrap_or("");
        if status != "101" {
            return Err(format!("Unexpected server response: {status}"));
        }
        Ok(conn)
    }

    fn tls_handshake(&mut self, deadline: Instant) -> Result<(), String> {
        loop {
            self.flush_tls()?;
            let done = match self.tls.as_ref() {
                Some(t) => !t.is_handshaking(),
                None => true,
            };
            if done {
                return Ok(());
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("tls handshake timeout".into());
            }
            let wait = (deadline - now).min(Duration::from_millis(200));
            let _ = self.stream.set_read_timeout(Some(wait.max(Duration::from_millis(1))));
            match self.read_tls_once()? {
                true => {}
                false => continue,
            }
        }
    }

    /// One underlying TLS/TCP read; `true` = progress, `false` = timeout.
    /// Error on EOF or TLS failure.
    fn read_tls_once(&mut self) -> Result<bool, String> {
        let mut tmp = [0u8; 16 * 1024];
        if let Some(tls) = self.tls.as_mut() {
            match tls.read_tls(&mut self.stream) {
                Ok(0) => return Err("eof".into()),
                Ok(_) => {
                    tls.process_new_packets().map_err(|e| format!("tls: {e}"))?;
                    loop {
                        match tls.reader().read(&mut tmp) {
                            Ok(0) => break,
                            Ok(n) => self.rxbuf.extend_from_slice(&tmp[..n]),
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                            Err(e) => return Err(format!("tls read: {e}")),
                        }
                    }
                    Ok(true)
                }
                Err(e)
                    if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) =>
                {
                    Ok(false)
                }
                Err(e) => Err(format!("read: {e}")),
            }
        } else {
            match self.stream.read(&mut tmp) {
                Ok(0) => Err("eof".into()),
                Ok(n) => {
                    self.rxbuf.extend_from_slice(&tmp[..n]);
                    Ok(true)
                }
                Err(e)
                    if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) =>
                {
                    Ok(false)
                }
                Err(e) => Err(format!("read: {e}")),
            }
        }
    }

    /// Wait up to `wait` for more bytes. `true` = data arrived, `false` = timeout.
    fn pump_read(&mut self, wait: Duration) -> Result<bool, String> {
        let _ = self.stream.set_read_timeout(Some(wait.max(Duration::from_millis(1))));
        self.read_tls_once()
    }

    fn flush_tls(&mut self) -> Result<(), String> {
        if let Some(tls) = self.tls.as_mut() {
            while tls.wants_write() {
                tls.write_tls(&mut self.stream).map_err(|e| format!("write: {e}"))?;
            }
        }
        Ok(())
    }

    fn write_raw(&mut self, bytes: &[u8]) -> Result<(), String> {
        if let Some(tls) = self.tls.as_mut() {
            tls.writer().write_all(bytes).map_err(|e| format!("write: {e}"))?;
            self.flush_tls()
        } else {
            self.stream.write_all(bytes).map_err(|e| format!("write: {e}"))
        }
    }

    pub fn send(&mut self, opcode: u8, payload: &[u8]) -> Result<(), String> {
        if opcode >= 0x8 && payload.len() > 125 {
            return Err("control frame too large".into());
        }
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0f));
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | len as u8);
        } else if len <= 0xffff {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        random_bytes(&mut mask);
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        self.write_raw(&frame)
    }

    pub fn send_text(&mut self, s: &str) -> Result<(), String> {
        self.send(OP_TEXT, s.as_bytes())
    }

    pub fn send_binary(&mut self, b: &[u8]) -> Result<(), String> {
        self.send(OP_BINARY, b)
    }

    pub fn send_ping(&mut self, payload: &[u8]) -> Result<(), String> {
        self.send(OP_PING, payload)
    }

    pub fn send_pong(&mut self, payload: &[u8]) -> Result<(), String> {
        self.send(OP_PONG, payload)
    }

    /// Queue a close frame (code 0 = no status payload).
    pub fn send_close(&mut self, code: u16, reason: &str) -> Result<(), String> {
        let mut payload = Vec::new();
        if code != 0 {
            payload.extend_from_slice(&code.to_be_bytes());
            let rb = reason.as_bytes();
            let take = rb.len().min(123);
            payload.extend_from_slice(&rb[..take]);
        }
        self.send(OP_CLOSE, &payload)
    }

    /// Wait up to `wait` for the next complete data/control frame.
    pub fn poll_frame(&mut self, wait: Duration) -> Result<(Poll, Option<Frame>), String> {
        if let Some(frame) = self.try_parse_frame()? {
            return Ok((Poll::Frame, Some(frame)));
        }
        match self.pump_read(wait) {
            Ok(true) => {}
            Ok(false) => return Ok((Poll::Timeout, None)),
            Err(e) if e == "eof" => return Ok((Poll::Closed, None)),
            Err(e) => return Err(e),
        }
        match self.try_parse_frame() {
            Ok(Some(frame)) => Ok((Poll::Frame, Some(frame))),
            Ok(None) => Ok((Poll::Timeout, None)),
            Err(e) => Err(e),
        }
    }

    fn try_parse_frame(&mut self) -> Result<Option<Frame>, String> {
        // Parse buffered frames until one produces a complete data/control
        // message, or the buffer does not hold a whole frame yet.
        loop {
            match self.parse_one()? {
                Parsed::Frame(f) => return Ok(Some(f)),
                Parsed::Consumed => continue,
                Parsed::NeedMore => return Ok(None),
            }
        }
    }

    fn parse_one(&mut self) -> Result<Parsed, String> {
        let buf = &self.rxbuf;
        if buf.len() < 2 {
            return Ok(Parsed::NeedMore);
        }
        let b0 = buf[0];
        let b1 = buf[1];
        let fin = b0 & 0x80 != 0;
        let rsv = b0 & 0x70;
        if rsv != 0 {
            return Err("reserved WebSocket bits set".into());
        }
        let opcode = b0 & 0x0f;
        let masked = b1 & 0x80 != 0;
        let len7 = (b1 & 0x7f) as usize;
        let (len, mut off) = match len7 {
            126 => {
                if buf.len() < 4 {
                    return Ok(Parsed::NeedMore);
                }
                (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4)
            }
            127 => {
                if buf.len() < 10 {
                    return Ok(Parsed::NeedMore);
                }
                let b: [u8; 8] = buf[2..10].try_into().unwrap();
                let n = u64::from_be_bytes(b);
                if n > 64 * 1024 * 1024 {
                    return Err("WebSocket frame too large".into());
                }
                (n as usize, 10)
            }
            n => (n, 2),
        };
        let mask = if masked {
            if buf.len() < off + 4 {
                return Ok(Parsed::NeedMore);
            }
            let m = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
            off += 4;
            Some(m)
        } else {
            None
        };
        let total = off + len;
        if buf.len() < total {
            return Ok(Parsed::NeedMore);
        }
        let mut payload = self.rxbuf[off..total].to_vec();
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }
        self.rxbuf.drain(..total);

        if opcode >= 0x8 {
            if !fin || len > 125 {
                return Err("bad WebSocket control frame".into());
            }
            return Ok(Parsed::Frame(Frame { opcode, payload }));
        }
        match opcode {
            OP_CONT => {
                let Some((_orig_op, data)) = self.frag.as_mut() else {
                    return Err("unexpected continuation frame".into());
                };
                data.extend_from_slice(&payload);
                if fin {
                    let (orig_op, data) = self.frag.take().unwrap();
                    Ok(Parsed::Frame(Frame { opcode: orig_op, payload: data }))
                } else {
                    Ok(Parsed::Consumed)
                }
            }
            OP_TEXT | OP_BINARY => {
                if self.frag.is_some() {
                    return Err("interleaved data frame".into());
                }
                if fin {
                    Ok(Parsed::Frame(Frame { opcode, payload }))
                } else {
                    self.frag = Some((opcode, payload));
                    Ok(Parsed::Consumed)
                }
            }
            _ => Err(format!("unknown WebSocket opcode {opcode}")),
        }
    }
}

/// Extract close code/reason from a close frame payload.
pub fn parse_close_payload(payload: &[u8]) -> (u16, String) {
    if payload.len() >= 2 {
        let code = u16::from_be_bytes([payload[0], payload[1]]);
        let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
        (code, reason)
    } else {
        (1005, String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    fn read_client_frame<S: Read>(stream: &mut S) -> (u8, bool, Vec<u8>) {
        let mut h = [0u8; 2];
        stream.read_exact(&mut h).unwrap();
        let opcode = h[0] & 0x0f;
        let masked = h[1] & 0x80 != 0;
        let mut len = (h[1] & 0x7f) as usize;
        if len == 126 {
            let mut b = [0u8; 2];
            stream.read_exact(&mut b).unwrap();
            len = u16::from_be_bytes(b) as usize;
        } else if len == 127 {
            let mut b = [0u8; 8];
            stream.read_exact(&mut b).unwrap();
            len = u64::from_be_bytes(b) as usize;
        }
        let mut mask = [0u8; 4];
        if masked {
            stream.read_exact(&mut mask).unwrap();
        }
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).unwrap();
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        (opcode, masked, payload)
    }

    fn write_server_frame<S: Write>(stream: &mut S, fin: bool, opcode: u8, payload: &[u8]) {
        let mut f = vec![(if fin { 0x80 } else { 0 }) | opcode];
        if payload.len() < 126 {
            f.push(payload.len() as u8);
        } else if payload.len() <= 0xffff {
            f.push(126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            f.push(127);
            f.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        f.extend_from_slice(payload);
        stream.write_all(&f).unwrap();
    }

    #[test]
    fn plain_ws_handshake_echo_fragments_ping_and_close() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).unwrap();
                req.push(b[0]);
            }
            let text = String::from_utf8_lossy(&req);
            assert!(text.starts_with("GET /stream?x=1 HTTP/1.1\r\n"));
            assert!(text.to_lowercase().contains("upgrade: websocket\r\n"));
            assert!(text.to_lowercase().contains("authorization: bearer tok\r\n"));
            assert!(text.to_lowercase().contains("sec-websocket-key: "));
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n").unwrap();
            // 1) expect masked text "hi"
            let (op, masked, payload) = read_client_frame(&mut s);
            assert_eq!(op, OP_TEXT);
            assert!(masked, "client frames must be masked");
            assert_eq!(payload, b"hi");
            // echo + fragmented message + ping
            write_server_frame(&mut s, true, OP_TEXT, b"echo:hi");
            write_server_frame(&mut s, false, OP_TEXT, b"hel");
            write_server_frame(&mut s, true, OP_CONT, b"lo");
            write_server_frame(&mut s, true, OP_PING, b"p");
            // 2) expect masked binary "x" and pong "p"
            let (op, masked, payload) = read_client_frame(&mut s);
            assert_eq!((op, masked, payload), (OP_BINARY, true, b"x".to_vec()));
            let (op, _, payload) = read_client_frame(&mut s);
            assert_eq!((op, payload), (OP_PONG, b"p".to_vec()));
            // 3) expect close, reply close and EOF
            let (op, _, _payload) = read_client_frame(&mut s);
            assert_eq!(op, OP_CLOSE);
            write_server_frame(&mut s, true, OP_CLOSE, &[0x03, 0xe8]);
        });

        let headers = vec![
            ("Authorization".to_string(), "Bearer tok".to_string()),
            ("Host".to_string(), "ignored.example".to_string()),
        ];
        let mut c = WsConn::connect(&format!("ws://{addr}/stream?x=1"), &headers, Duration::from_secs(3)).unwrap();
        c.send_text("hi").unwrap();
        let mut got = Vec::new();
        let mut sent_extra = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            let (poll, frame) = c.poll_frame(Duration::from_millis(100)).unwrap();
            match (poll, frame) {
                (Poll::Timeout, _) => continue,
                (Poll::Closed, _) => break,
                (Poll::Frame, Some(f)) => match f.opcode {
                    OP_TEXT => {
                        got.push(String::from_utf8(f.payload).unwrap());
                        if got.len() == 2 && !sent_extra {
                            c.send_binary(b"x").unwrap();
                            c.send_pong(b"p").unwrap();
                            c.send_close(1000, "done").unwrap();
                            sent_extra = true;
                        }
                    }
                    OP_PING => {
                        assert_eq!(f.payload, b"p");
                    }
                    OP_CLOSE => {
                        let (code, _) = parse_close_payload(&f.payload);
                        assert_eq!(code, 1000);
                        break;
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        assert_eq!(got, vec!["echo:hi".to_string(), "hello".to_string()]);
        server.join().unwrap();
    }

    #[test]
    fn wss_upgrade_trusts_ssl_cert_file_pem() {
        use rustls::{Certificate, PrivateKey, ServerConfig, ServerConnection, StreamOwned};
        use std::sync::Arc;
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/tls");
        let leaf = crate::util::pem_certificates(&std::fs::read_to_string(dir.join("leaf.pem")).unwrap());
        let key = crate::util::pem_blocks(&std::fs::read_to_string(dir.join("leaf-key.pem")).unwrap(), "PRIVATE KEY");
        let cfg = ServerConfig::builder()
            .with_safe_defaults()
            .with_no_client_auth()
            .with_single_cert(
                leaf.into_iter().map(Certificate).collect(),
                PrivateKey(key.into_iter().next().unwrap()),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            let tls = ServerConnection::new(Arc::new(cfg)).unwrap();
            let mut s = StreamOwned::new(tls, sock);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                s.read_exact(&mut b).unwrap();
                req.push(b[0]);
            }
            let text = String::from_utf8_lossy(&req);
            assert!(text.starts_with("GET /secure?q=1 HTTP/1.1\r\n"), "got {text:?}");
            assert!(text.to_lowercase().contains("authorization: bearer tok\r\n"));
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n").unwrap();
            let (op, masked, payload) = read_client_frame(&mut s);
            assert_eq!((op, masked, payload), (OP_TEXT, true, b"hi".to_vec()));
            write_server_frame(&mut s, true, OP_TEXT, b"tls:hi");
            let (op, _, _) = read_client_frame(&mut s);
            assert_eq!(op, OP_CLOSE);
            write_server_frame(&mut s, true, OP_CLOSE, &[0x03, 0xe8]);
        });

        let headers = vec![("Authorization".to_string(), "Bearer tok".to_string())];
        let url = format!("wss://localhost:{}/secure?q=1", addr.port());
        let mut c = WsConn::connect(&url, &headers, Duration::from_secs(5)).unwrap();
        c.send_text("hi").unwrap();
        let mut got = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut closed = false;
        while Instant::now() < deadline {
            match c.poll_frame(Duration::from_millis(100)).unwrap() {
                (Poll::Timeout, _) => continue,
                (Poll::Closed, _) => break,
                (Poll::Frame, Some(f)) => match f.opcode {
                    OP_TEXT => {
                        got.push(String::from_utf8(f.payload).unwrap());
                        c.send_close(1000, "done").unwrap();
                    }
                    OP_CLOSE => {
                        assert_eq!(parse_close_payload(&f.payload).0, 1000);
                        closed = true;
                        break;
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        assert_eq!(got, vec!["tls:hi".to_string()]);
        assert!(closed, "server close frame not received");
        server.join().unwrap();
    }

    #[test]
    fn rejects_non_101_and_bad_scheme() {
        assert!(WsConn::connect("http://127.0.0.1:1/", &[], Duration::from_millis(100)).is_err());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            s.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let err = WsConn::connect(&format!("ws://{addr}/x"), &[], Duration::from_secs(2)).unwrap_err();
        assert_eq!(err, "Unexpected server response: 401");
        t.join().unwrap();
    }

    #[test]
    fn close_payload_parsing() {
        assert_eq!(parse_close_payload(&[0x0f, 0xa1]), (4001, String::new()));
        assert_eq!(parse_close_payload(b"\x03\xe8bye"), (1000, "bye".into()));
        assert_eq!(parse_close_payload(&[]), (1005, String::new()));
    }
}
