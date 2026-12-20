//! Main-process Gateway WebSocket proxy, ported from the official
//! `sncsWsProxy.js`: one connection per channel slot (primary `sncs-ws-*`
//! and `sncs-team-ws-<0..7>-*`), CBOR/event-stream framing, WS-level
//! keepalive ping + inbound-idle watchdogs, and JSON events back to the
//! renderer.

use crate::gateway_codec::{
    build_gateway_input_frame, decode_gateway_frame, es_drain, GatewayFrame,
};
use crate::ws::{parse_close_payload, Poll, WsConn, OP_BINARY, OP_CLOSE, OP_PING, OP_PONG, OP_TEXT};
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

pub const MAX_TEAM_AGENT_SLOTS: u8 = 8;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const WS_PING_INTERVAL: Duration = Duration::from_secs(25);
const WS_PING_MAX_MISSED: u32 = 2;
const WS_INBOUND_IDLE: Duration = Duration::from_secs(60);
const WS_INBOUND_IDLE_BOOT: Duration = Duration::from_secs(130);
const WS_IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(15);
const WS_CLOSE_NETWORK_OFFLINE: u16 = 4004;

#[derive(Debug)]
pub enum WsCommand {
    SendJson(String),
    SendRaw(String),
    Close(u32, String),
    Shutdown,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SocketEvent {
    Open,
    ConnectFailed(String),
    Message(String),
    Error(String),
    Close {
        code: u16,
        reason: String,
        missed_pongs: Option<u32>,
        idle_ms: Option<u64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsAction {
    Connect,
    Send,
    SendRaw,
    Close,
}

/// Recognise the proxy IPC channel families. Returns `(prefix, action)` where
/// prefix is `sncs-ws` or `sncs-team-ws-<slot>` and event channels are
/// `<prefix>-message` / `<prefix>-error` / `<prefix>-close-event`.
pub fn parse_channel(channel: &str) -> Option<(String, WsAction)> {
    let (prefix, action) = if let Some(rest) = channel.strip_prefix("sncs-ws-") {
        ("sncs-ws".to_string(), rest)
    } else if let Some(rest) = channel.strip_prefix("sncs-team-ws-") {
        let (slot, action) = rest.split_once('-')?;
        let n: u8 = slot.parse().ok()?;
        if n >= MAX_TEAM_AGENT_SLOTS {
            return None;
        }
        (format!("sncs-team-ws-{n}"), action)
    } else {
        return None;
    };
    let action = match action {
        "connect" => WsAction::Connect,
        "send" => WsAction::Send,
        "send-raw" => WsAction::SendRaw,
        "close" => WsAction::Close,
        _ => return None,
    };
    Some((prefix, action))
}

/// Feed inbound Gateway bytes through the event-stream decoder. Partial
/// frames stay in `recv` for the next chunk.
pub fn absorb_gateway_bytes(recv: &mut Vec<u8>, data: &[u8]) -> Vec<SocketEvent> {
    recv.extend_from_slice(data);
    let (msgs, used) = es_drain(recv, 0);
    recv.drain(..used);
    let mut out = Vec::new();
    for msg in msgs {
        match decode_gateway_frame(&msg) {
            Some(GatewayFrame::Event(body)) => out.push(SocketEvent::Message(body)),
            Some(GatewayFrame::Error { body, .. }) => out.push(SocketEvent::Error(body)),
            None => {}
        }
    }
    out
}

/// Owns one Gateway socket until it closes, is superseded, or is shut down.
/// Emits `Open` (or `ConnectFailed`) exactly once, then `Message`/`Error`
/// events and a terminal `Close` event.
pub fn run_gateway_socket(
    url: String,
    headers: Vec<(String, String)>,
    cmds: Receiver<WsCommand>,
    emit: impl Fn(SocketEvent),
) {
    let parsed = match url::Url::parse(&url) {
        Ok(u) => u,
        Err(_) => {
            emit(SocketEvent::ConnectFailed("invalid URL".into()));
            return;
        }
    };
    if parsed.scheme() != "wss" {
        emit(SocketEvent::ConnectFailed("only wss:// URLs are allowed".into()));
        return;
    }
    let mut conn = match WsConn::connect(&url, &headers, CONNECT_TIMEOUT) {
        Ok(c) => c,
        Err(e) => {
            emit(SocketEvent::ConnectFailed(e));
            return;
        }
    };
    emit(SocketEvent::Open);

    let mut recv: Vec<u8> = Vec::new();
    let opened_at = Instant::now();
    let mut last_inbound = opened_at;
    let mut saw_inbound = false;
    let mut last_ping = opened_at;
    let mut pending_pong = false;
    let mut missed_pongs: u32 = 0;
    let mut last_idle_check = opened_at;
    let mut closing: Option<(Instant, u16, String)> = None;
    let mut close_sent_by_us = false;
    let mut ping_payload = [0u8; 4];

    loop {
        // 1) Commands from IPC.
        loop {
            match cmds.try_recv() {
                Ok(WsCommand::Shutdown) | Err(TryRecvError::Disconnected) => return,
                Err(TryRecvError::Empty) => break,
                Ok(WsCommand::SendJson(json)) => {
                    if !close_sent_by_us {
                        let frame = build_gateway_input_frame(&json);
                        if let Err(e) = conn.send_binary(&frame) {
                            emit(SocketEvent::Error(e));
                            emit(SocketEvent::Close {
                                code: 1006,
                                reason: String::new(),
                                missed_pongs: None,
                                idle_ms: None,
                            });
                            return;
                        }
                    }
                }
                Ok(WsCommand::SendRaw(text)) => {
                    if !close_sent_by_us {
                        if let Err(e) = conn.send_text(&text) {
                            emit(SocketEvent::Error(e));
                            emit(SocketEvent::Close {
                                code: 1006,
                                reason: String::new(),
                                missed_pongs: None,
                                idle_ms: None,
                            });
                            return;
                        }
                    }
                }
                Ok(WsCommand::Close(code, reason)) => {
                    if code as u16 == WS_CLOSE_NETWORK_OFFLINE {
                        let reason = if reason.is_empty() { "network_offline".to_string() } else { reason };
                        emit(SocketEvent::Close {
                            code: WS_CLOSE_NETWORK_OFFLINE,
                            reason,
                            missed_pongs: None,
                            idle_ms: None,
                        });
                        return;
                    }
                    if !close_sent_by_us {
                        let c = code as u16;
                        let _ = conn.send_close(c, &reason);
                        close_sent_by_us = true;
                        closing = Some((Instant::now(), c, reason));
                    }
                }
            }
        }

        let now = Instant::now();

        // 2) Ping watchdog (25s interval, two consecutive missed pongs terminate).
        if !close_sent_by_us && now.duration_since(last_ping) >= WS_PING_INTERVAL {
            if pending_pong {
                missed_pongs += 1;
                if missed_pongs >= WS_PING_MAX_MISSED {
                    emit(SocketEvent::Close {
                        code: 4002,
                        reason: format!("ping_timeout after {missed_pongs} missed pongs"),
                        missed_pongs: Some(missed_pongs),
                        idle_ms: None,
                    });
                    return;
                }
            }
            pending_pong = true;
            last_ping = now;
            crate::util::random_bytes(&mut ping_payload);
            if conn.send_ping(&ping_payload).is_err() {
                emit(SocketEvent::Close {
                    code: 1006,
                    reason: String::new(),
                    missed_pongs: None,
                    idle_ms: None,
                });
                return;
            }
        }

        // 3) Inbound-idle watchdog (60s steady / 130s boot, checked every 15s).
        if !close_sent_by_us && now.duration_since(last_idle_check) >= WS_IDLE_CHECK_INTERVAL {
            last_idle_check = now;
            let threshold = if saw_inbound { WS_INBOUND_IDLE } else { WS_INBOUND_IDLE_BOOT };
            let idle = now.duration_since(last_inbound);
            if idle >= threshold {
                let phase = if saw_inbound { "steady" } else { "boot" };
                emit(SocketEvent::Close {
                    code: 4003,
                    reason: format!("inbound idle for {}s ({phase})", idle.as_secs()),
                    missed_pongs: None,
                    idle_ms: Some(idle.as_millis() as u64),
                });
                return;
            }
        }

        // 4) Client-requested close that never got an answer.
        if let Some((at, code, reason)) = &closing {
            if at.elapsed() >= Duration::from_secs(3) {
                emit(SocketEvent::Close {
                    code: *code,
                    reason: reason.clone(),
                    missed_pongs: None,
                    idle_ms: None,
                });
                return;
            }
        }

        // 5) Inbound frames (socket read timeout bounds the command latency).
        match conn.poll_frame(Duration::from_millis(25)) {
            Ok((Poll::Timeout, _)) => {}
            Ok((Poll::Closed, _)) => {
                let (code, reason) = closing
                    .as_ref()
                    .map(|(_, c, r)| (*c, r.clone()))
                    .unwrap_or((1006, String::new()));
                emit(SocketEvent::Close { code, reason, missed_pongs: None, idle_ms: None });
                return;
            }
            Ok((Poll::Frame, Some(frame))) => match frame.opcode {
                OP_TEXT | OP_BINARY => {
                    last_inbound = Instant::now();
                    saw_inbound = true;
                    for ev in absorb_gateway_bytes(&mut recv, &frame.payload) {
                        emit(ev);
                    }
                }
                OP_PING => {
                    let _ = conn.send_pong(&frame.payload);
                }
                OP_PONG => {
                    pending_pong = false;
                    missed_pongs = 0;
                }
                OP_CLOSE => {
                    let (code, reason) = parse_close_payload(&frame.payload);
                    if !close_sent_by_us {
                        let _ = conn.send_close(code, "");
                    }
                    emit(SocketEvent::Close { code, reason, missed_pongs: None, idle_ms: None });
                    return;
                }
                _ => {}
            },
            Ok((Poll::Frame, None)) => {}
            Err(e) => {
                if let Some((_, code, reason)) = closing.as_ref() {
                    emit(SocketEvent::Close {
                        code: *code,
                        reason: reason.clone(),
                        missed_pongs: None,
                        idle_ms: None,
                    });
                } else {
                    emit(SocketEvent::Error(e));
                    emit(SocketEvent::Close {
                        code: 1006,
                        reason: String::new(),
                        missed_pongs: None,
                        idle_ms: None,
                    });
                }
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway_codec::{cbor_decode, cbor_encode, es_encode, es_drain, Cbor};
    use crate::ws::{OP_BINARY, OP_CLOSE, OP_TEXT};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    fn read_client_frame<S: Read>(stream: &mut S) -> (u8, Vec<u8>) {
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
        (opcode, payload)
    }

    fn write_server_frame<S: Write>(stream: &mut S, opcode: u8, payload: &[u8]) {
        let mut f = vec![0x80 | opcode];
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

    fn next_event(rx: &mpsc::Receiver<SocketEvent>) -> SocketEvent {
        rx.recv_timeout(Duration::from_secs(10)).expect("no event")
    }

    /// End-to-end proxy loop over TLS: connect → binary CBOR/ES input →
    /// inbound rawOutputEvent → raw text → close. Uses the pinned test CA
    /// through SSL_CERT_FILE, like the ws.rs TLS test.
    #[test]
    fn gateway_socket_roundtrip_over_tls() {
        use rustls::{Certificate, PrivateKey, ServerConfig, ServerConnection, StreamOwned};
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
            assert!(
                text.starts_with("GET /ws/service/SpaceNeedleConversationService/operation/ChatBidirectionalStream HTTP/1.1\r\n"),
                "got {text:?}"
            );
            assert!(text.to_lowercase().contains("authorization: bearer jwt-1\r\n"));
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n").unwrap();
            // Outbound JSON is CBOR+event-stream encoded as a binary frame.
            let (op, payload) = read_client_frame(&mut s);
            assert_eq!(op, OP_BINARY);
            let (msgs, _) = es_drain(&payload, 0);
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0].header_text(":event-type"), "rawInputEvent");
            let decoded = cbor_decode(&msgs[0].payload).unwrap();
            match decoded.map_text("payload").unwrap() {
                Cbor::Bytes(j) => assert_eq!(j.as_slice(), br#"{"type":"session_connect","session_id":"s1"}"#),
                other => panic!("unexpected payload {other:?}"),
            }
            // Inbound event frame → renderer message.
            let inner = cbor_encode(&Cbor::Map(vec![(
                Cbor::Text("payload".into()),
                Cbor::Bytes(br#"{"type":"connected","payload":{"ok":true}}"#.to_vec()),
            )]));
            let frame = es_encode(
                &[(":event-type", "rawOutputEvent"), (":message-type", "event")],
                &inner,
            );
            write_server_frame(&mut s, OP_BINARY, &frame);
            // Raw text passthrough.
            let (op, payload) = read_client_frame(&mut s);
            assert_eq!((op, payload), (OP_TEXT, b"raw-ping".to_vec()));
            // Close is echoed, then the server closes too.
            let (op, payload) = read_client_frame(&mut s);
            assert_eq!(op, OP_CLOSE);
            assert_eq!(parse_close_payload(&payload).0, 1000);
            write_server_frame(&mut s, OP_CLOSE, &[0x03, 0xe8]);
        });

        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        let url = format!(
            "wss://localhost:{}/ws/service/SpaceNeedleConversationService/operation/ChatBidirectionalStream",
            addr.port()
        );
        let client = thread::spawn(move || {
            run_gateway_socket(
                url,
                vec![("Authorization".into(), "Bearer jwt-1".into())],
                cmd_rx,
                move |e| {
                    let _ = ev_tx.send(e);
                },
            );
        });
        assert_eq!(next_event(&ev_rx), SocketEvent::Open);
        cmd_tx.send(WsCommand::SendJson(r#"{"type":"session_connect","session_id":"s1"}"#.into())).unwrap();
        assert_eq!(
            next_event(&ev_rx),
            SocketEvent::Message(r#"{"type":"connected","payload":{"ok":true}}"#.into())
        );
        cmd_tx.send(WsCommand::SendRaw("raw-ping".into())).unwrap();
        cmd_tx.send(WsCommand::Close(1000, String::new())).unwrap();
        assert_eq!(
            next_event(&ev_rx),
            SocketEvent::Close { code: 1000, reason: String::new(), missed_pongs: None, idle_ms: None }
        );
        client.join().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn connect_refuses_non_wss_and_bad_urls() {
        let (tx, rx) = mpsc::channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        run_gateway_socket("ws://localhost:1/x".into(), vec![], rx, move |e| {
            let _ = ev_tx.send(e);
        });
        assert_eq!(next_event(&ev_rx), SocketEvent::ConnectFailed("only wss:// URLs are allowed".into()));
        drop(tx);
    }

    #[test]
    fn parses_primary_and_team_channels() {
        assert_eq!(parse_channel("sncs-ws-connect"), Some(("sncs-ws".into(), WsAction::Connect)));
        assert_eq!(parse_channel("sncs-ws-send-raw"), Some(("sncs-ws".into(), WsAction::SendRaw)));
        assert_eq!(parse_channel("sncs-ws-close"), Some(("sncs-ws".into(), WsAction::Close)));
        assert_eq!(parse_channel("sncs-team-ws-3-send"), Some(("sncs-team-ws-3".into(), WsAction::Send)));
        assert_eq!(parse_channel("sncs-team-ws-8-send"), None);
        assert_eq!(parse_channel("sncs-team-ws-x-send"), None);
        assert_eq!(parse_channel("sncs-ws-message"), None);
        assert_eq!(parse_channel("get-sncs-jwt"), None);
    }

    #[test]
    fn absorbs_chunked_gateway_frames() {
        let payload = cbor_encode(&Cbor::Map(vec![(
            Cbor::Text("payload".into()),
            Cbor::Bytes(br#"{"type":"connected","payload":{"user":{"email":"a@b.c"}}}"#.to_vec()),
        )]));
        let ev = es_encode(
            &[(":event-type", "rawOutputEvent"), (":message-type", "event")],
            &payload,
        );
        let err = es_encode(
            &[(":message-type", "exception"), (":exception-type", "ValidationException"), (":error-message", "bad input")],
            &[],
        );
        let mut buf = veccat(&ev, &err);
        // Feed one byte at a time; events must appear exactly once at frame ends.
        let mut recv = Vec::new();
        let mut events = Vec::new();
        let mut split = 0;
        for i in 0..buf.len() {
            if i == ev.len() {
                split = i;
            }
            events.extend(absorb_gateway_bytes(&mut recv, &buf[i..i + 1]));
        }
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0],
            SocketEvent::Message(r#"{"type":"connected","payload":{"user":{"email":"a@b.c"}}}"#.into())
        );
        assert_eq!(events[1], SocketEvent::Error("[ValidationException] bad input".into()));
        assert!(recv.is_empty());
        assert_eq!(split, ev.len());
        // Feeding a partial frame leaves it buffered and emits nothing yet.
        buf.truncate(ev.len() / 2);
        let mut recv2 = Vec::new();
        assert!(absorb_gateway_bytes(&mut recv2, &buf).is_empty());
        assert_eq!(recv2.len(), ev.len() / 2);
    }

    fn veccat(a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut v = a.to_vec();
        v.extend_from_slice(b);
        v
    }
}
