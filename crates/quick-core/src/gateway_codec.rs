//! Gateway WSS bidi codec: CBOR + AWS event-stream framing, ported from
//! the official main process `gatewayBidiCodec.js` (RPC v2).
//!
//! Outbound: JSON string → UTF-8 bytes → CBOR map `{payload: bytes}` →
//! AWS event-stream frame with `rawInputEvent` headers.
//! Inbound: event-stream frame → CBOR decode → `{payload: bytes|string}` →
//! JSON string (or an error/exception frame's body).
//!
//! Everything here is pure (no I/O), so unit tests pin byte-for-byte
//! parity with vectors produced from the official JS.

#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
}

impl Cbor {
    pub fn map_text<'a>(&'a self, key: &str) -> Option<&'a Cbor> {
        let Cbor::Map(entries) = self else { return None };
        entries.iter().find_map(|(k, v)| match k {
            Cbor::Text(t) if t == key => Some(v),
            _ => None,
        })
    }
}

fn encode_head(major: u8, n: u64, out: &mut Vec<u8>) {
    let mt = major << 5;
    if n < 24 {
        out.push(mt | n as u8);
    } else if n < 0x100 {
        out.push(mt | 24);
        out.push(n as u8);
    } else if n < 0x10000 {
        out.push(mt | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n < 0x1_0000_0000 {
        out.push(mt | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(mt | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

pub fn cbor_encode(v: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(v, &mut out);
    out
}

fn encode_into(v: &Cbor, out: &mut Vec<u8>) {
    match v {
        Cbor::Null => out.push(0xf6),
        Cbor::Bool(true) => out.push(0xf5),
        Cbor::Bool(false) => out.push(0xf4),
        Cbor::Int(n) if *n >= 0 => encode_head(0, *n as u64, out),
        Cbor::Int(n) => {
            let m = (-1i128 - *n as i128) as u64;
            encode_head(1, m, out);
        }
        Cbor::Float(f) => {
            out.push(0xfb);
            out.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        Cbor::Bytes(b) => {
            encode_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        Cbor::Text(s) => {
            encode_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        Cbor::Array(items) => {
            encode_head(4, items.len() as u64, out);
            for item in items {
                encode_into(item, out);
            }
        }
        Cbor::Map(entries) => {
            encode_head(5, entries.len() as u64, out);
            for (k, v) in entries {
                encode_into(k, out);
                encode_into(v, out);
            }
        }
    }
}

/// Decode one CBOR item starting at `pos`; returns `(value, next_pos)`.
pub fn cbor_decode_at(data: &[u8], mut pos: usize) -> Result<(Cbor, usize), String> {
    let ib = *data.get(pos).ok_or("truncated CBOR")?;
    pos += 1;
    let major = ib >> 5;
    let ai = ib & 0x1f;
    if major == 7 {
        return match ai {
            20 => Ok((Cbor::Bool(false), pos)),
            21 => Ok((Cbor::Bool(true), pos)),
            22 | 23 => Ok((Cbor::Null, pos)),
            25 => {
                let h = u16::from_be_bytes([*data.get(pos).ok_or("truncated f16")?, *data.get(pos + 1).ok_or("truncated f16")?]);
                Ok((Cbor::Float(half_to_f64(h)), pos + 2))
            }
            26 => {
                let b: [u8; 4] = data.get(pos..pos + 4).ok_or("truncated f32")?.try_into().unwrap();
                Ok((Cbor::Float(f32::from_bits(u32::from_be_bytes(b)) as f64), pos + 4))
            }
            27 => {
                let b: [u8; 8] = data.get(pos..pos + 8).ok_or("truncated f64")?.try_into().unwrap();
                Ok((Cbor::Float(f64::from_bits(u64::from_be_bytes(b))), pos + 8))
            }
            _ => Ok((Cbor::Null, pos)),
        };
    }
    let (n, mut i): (Option<u64>, usize) = match ai {
        0..=23 => (Some(ai as u64), pos),
        24 => (Some(*data.get(pos).ok_or("truncated ai24")? as u64), pos + 1),
        25 => {
            let b: [u8; 2] = data.get(pos..pos + 2).ok_or("truncated ai25")?.try_into().unwrap();
            (Some(u16::from_be_bytes(b) as u64), pos + 2)
        }
        26 => {
            let b: [u8; 4] = data.get(pos..pos + 4).ok_or("truncated ai26")?.try_into().unwrap();
            (Some(u32::from_be_bytes(b) as u64), pos + 4)
        }
        27 => {
            let b: [u8; 8] = data.get(pos..pos + 8).ok_or("truncated ai27")?.try_into().unwrap();
            (Some(u64::from_be_bytes(b)), pos + 8)
        }
        31 => (None, pos),
        _ => return Err("reserved CBOR additional-info".into()),
    };
    match major {
        0 => Ok((Cbor::Int(n.ok_or("indefinite uint")? as i64), i)),
        1 => {
            let n = n.ok_or("indefinite negative int")?;
            Ok((Cbor::Int((-1i128 - n as i128) as i64), i))
        }
        2 => {
            if let Some(n) = n {
                let end = i + n as usize;
                let b = data.get(i..end).ok_or("truncated bytes")?.to_vec();
                Ok((Cbor::Bytes(b), end))
            } else {
                let mut out = Vec::new();
                while *data.get(i).ok_or("truncated indefinite bytes")? != 0xff {
                    match cbor_decode_at(data, i)? {
                        (Cbor::Bytes(chunk), ni) => {
                            out.extend_from_slice(&chunk);
                            i = ni;
                        }
                        _ => return Err("bad indefinite bytes chunk".into()),
                    }
                }
                Ok((Cbor::Bytes(out), i + 1))
            }
        }
        3 => {
            if let Some(n) = n {
                let end = i + n as usize;
                let raw = data.get(i..end).ok_or("truncated text")?;
                let s = std::str::from_utf8(raw).map_err(|_| "bad utf8")?.to_string();
                Ok((Cbor::Text(s), end))
            } else {
                let mut out = String::new();
                while *data.get(i).ok_or("truncated indefinite text")? != 0xff {
                    match cbor_decode_at(data, i)? {
                        (Cbor::Text(chunk), ni) => {
                            out.push_str(&chunk);
                            i = ni;
                        }
                        _ => return Err("bad indefinite text chunk".into()),
                    }
                }
                Ok((Cbor::Text(out), i + 1))
            }
        }
        4 => {
            let mut arr = Vec::new();
            if let Some(n) = n {
                for _ in 0..n.min(1_000_000) {
                    let (v, ni) = cbor_decode_at(data, i)?;
                    arr.push(v);
                    i = ni;
                }
            } else {
                while *data.get(i).ok_or("truncated indefinite array")? != 0xff {
                    let (v, ni) = cbor_decode_at(data, i)?;
                    arr.push(v);
                    i = ni;
                }
                i += 1;
            }
            Ok((Cbor::Array(arr), i))
        }
        5 => {
            let mut map = Vec::new();
            if let Some(n) = n {
                for _ in 0..n.min(1_000_000) {
                    let (k, ki) = cbor_decode_at(data, i)?;
                    let (v, vi) = cbor_decode_at(data, ki)?;
                    map.push((k, v));
                    i = vi;
                }
            } else {
                while *data.get(i).ok_or("truncated indefinite map")? != 0xff {
                    let (k, ki) = cbor_decode_at(data, i)?;
                    let (v, vi) = cbor_decode_at(data, ki)?;
                    map.push((k, v));
                    i = vi;
                }
                i += 1;
            }
            Ok((Cbor::Map(map), i))
        }
        6 => {
            // Tag: skip the tag number and decode the tagged value.
            let (_v, ni) = cbor_decode_at(data, i)?;
            Ok((_v, ni))
        }
        _ => Err(format!("bad CBOR major type {major}")),
    }
}

pub fn cbor_decode(data: &[u8]) -> Result<Cbor, String> {
    cbor_decode_at(data, 0).map(|(v, _)| v)
}

fn half_to_f64(h: u16) -> f64 {
    let sign = if h & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exp = (h >> 10) & 0x1f;
    let mant = (h & 0x3ff) as f64;
    let val = if exp == 0 {
        mant * 2f64.powi(-24)
    } else if exp == 31 {
        if mant == 0.0 { f64::INFINITY } else { f64::NAN }
    } else {
        (1024.0 + mant) * 2f64.powi(exp as i32 - 25)
    };
    sign * val
}

// ---------------------------------------------------------------------------
// AWS event-stream framing
// ---------------------------------------------------------------------------

const HV_BOOL_TRUE: u8 = 0;
const HV_BOOL_FALSE: u8 = 1;
const HV_BYTE: u8 = 2;
const HV_SHORT: u8 = 3;
const HV_INT: u8 = 4;
const HV_LONG: u8 = 5;
const HV_BYTES: u8 = 6;
const HV_STRING: u8 = 7;
const HV_TIMESTAMP: u8 = 8;
const HV_UUID: u8 = 9;

#[derive(Debug, Clone, PartialEq)]
pub enum HeaderValue {
    Bool(bool),
    Byte(u8),
    Short(u16),
    Int(u32),
    Long(u64),
    Bytes(Vec<u8>),
    Text(String),
    Timestamp(u64),
    Uuid([u8; 16]),
}

impl HeaderValue {
    pub fn as_text(&self) -> Option<&str> {
        match self {
            HeaderValue::Text(s) => Some(s),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EsMessage {
    pub headers: Vec<(String, HeaderValue)>,
    pub payload: Vec<u8>,
}

impl EsMessage {
    pub fn header(&self, name: &str) -> Option<&HeaderValue> {
        self.headers.iter().find_map(|(k, v)| (k == name).then_some(v))
    }
    pub fn header_text(&self, name: &str) -> &str {
        self.header(name).and_then(HeaderValue::as_text).unwrap_or("")
    }
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Encode headers (all string values) + payload as an AWS event-stream frame.
pub fn es_encode(headers: &[(&str, &str)], payload: &[u8]) -> Vec<u8> {
    let mut hb = Vec::new();
    for (name, value) in headers {
        let name = name.as_bytes();
        let value = value.as_bytes();
        let nl = name.len().min(255) as u8;
        hb.push(nl);
        hb.extend_from_slice(&name[..nl as usize]);
        hb.push(HV_STRING);
        let vl = value.len().min(65535) as u16;
        hb.extend_from_slice(&vl.to_be_bytes());
        hb.extend_from_slice(&value[..vl as usize]);
    }
    let headers_len = hb.len();
    let total_len = 4 + 4 + 4 + headers_len + payload.len() + 4;
    let mut msg = vec![0u8; total_len];
    msg[0..4].copy_from_slice(&(total_len as u32).to_be_bytes());
    msg[4..8].copy_from_slice(&(headers_len as u32).to_be_bytes());
    let prelude_crc = crc32(&msg[0..8]);
    msg[8..12].copy_from_slice(&prelude_crc.to_be_bytes());
    msg[12..12 + headers_len].copy_from_slice(&hb);
    msg[12 + headers_len..12 + headers_len + payload.len()].copy_from_slice(payload);
    let crc = crc32(&msg[0..total_len - 4]);
    msg[total_len - 4..].copy_from_slice(&crc.to_be_bytes());
    msg
}

fn u32_be(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn parse_headers(buf: &[u8], hstart: usize, hend: usize) -> Option<Vec<(String, HeaderValue)>> {
    if hend > buf.len() {
        return None;
    }
    let mut headers = Vec::new();
    let mut j = hstart;
    while j < hend {
        let nl = *buf.get(j)? as usize;
        j += 1;
        let name = std::str::from_utf8(buf.get(j..j + nl)?).ok()?.to_string();
        j += nl;
        let vt = *buf.get(j)?;
        j += 1;
        let v = match vt {
            HV_BOOL_TRUE => HeaderValue::Bool(true),
            HV_BOOL_FALSE => HeaderValue::Bool(false),
            HV_BYTE => {
                let v = *buf.get(j)?;
                j += 1;
                HeaderValue::Byte(v)
            }
            HV_SHORT => {
                let b = buf.get(j..j + 2)?;
                j += 2;
                HeaderValue::Short(u16::from_be_bytes([b[0], b[1]]))
            }
            HV_INT => {
                let v = u32_be(buf, j)?;
                j += 4;
                HeaderValue::Int(v)
            }
            HV_LONG => {
                let b: [u8; 8] = buf.get(j..j + 8)?.try_into().ok()?;
                j += 8;
                HeaderValue::Long(u64::from_be_bytes(b))
            }
            HV_BYTES => {
                let b = buf.get(j..j + 2)?;
                let bl = u16::from_be_bytes([b[0], b[1]]) as usize;
                j += 2;
                let v = buf.get(j..j + bl)?.to_vec();
                j += bl;
                HeaderValue::Bytes(v)
            }
            HV_STRING => {
                let b = buf.get(j..j + 2)?;
                let vl = u16::from_be_bytes([b[0], b[1]]) as usize;
                j += 2;
                let v = std::str::from_utf8(buf.get(j..j + vl)?).ok()?.to_string();
                j += vl;
                HeaderValue::Text(v)
            }
            HV_TIMESTAMP => {
                let b: [u8; 8] = buf.get(j..j + 8)?.try_into().ok()?;
                j += 8;
                HeaderValue::Timestamp(u64::from_be_bytes(b))
            }
            HV_UUID => {
                let b: [u8; 16] = buf.get(j..j + 16)?.try_into().ok()?;
                j += 16;
                HeaderValue::Uuid(b)
            }
            _ => return None,
        };
        headers.push((name, v));
    }
    Some(headers)
}

/// Drain complete AWS event-stream frames from `buffer` starting at `offset`.
/// Returns the parsed messages and the number of bytes consumed.
pub fn es_drain(buffer: &[u8], offset: usize) -> (Vec<EsMessage>, usize) {
    let mut messages = Vec::new();
    let n = buffer.len();
    let mut pos = offset;
    while pos + 16 <= n {
        let Some(total_len) = u32_be(buffer, pos) else { break };
        let total_len = total_len as usize;
        if total_len < 16 || total_len > 16 * 1024 * 1024 {
            pos += 1;
            continue;
        }
        if pos + total_len > n {
            break;
        }
        let Some(headers_len) = u32_be(buffer, pos + 4) else { break };
        let headers_len = headers_len as usize;
        let hstart = pos + 12;
        let hend = hstart.saturating_add(headers_len);
        if hend <= pos + total_len - 4 {
            if let Some(headers) = parse_headers(buffer, hstart, hend) {
                let payload = buffer[hend..pos + total_len - 4].to_vec();
                messages.push(EsMessage { headers, payload });
            }
        }
        pos += total_len;
    }
    (messages, pos - offset)
}

// ---------------------------------------------------------------------------
// Gateway app-level framing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub enum GatewayFrame {
    Event(String),
    Error { code: String, body: String },
}

/// Outbound app frame: JSON string → CBOR({payload: json_bytes}) → event-stream.
pub fn build_gateway_input_frame(json_string: &str) -> Vec<u8> {
    let inner = cbor_encode(&Cbor::Map(vec![(
        Cbor::Text("payload".into()),
        Cbor::Bytes(json_string.as_bytes().to_vec()),
    )]));
    es_encode(
        &[
            (":event-type", "rawInputEvent"),
            (":content-type", "application/cbor"),
            (":message-type", "event"),
        ],
        &inner,
    )
}

/// Decode one drained event-stream frame to an event JSON string or an error.
pub fn decode_gateway_frame(msg: &EsMessage) -> Option<GatewayFrame> {
    let mt = msg.header_text(":message-type");
    if mt == "error" || mt == "exception" {
        let code = {
            let c = msg.header_text(":error-code");
            if c.is_empty() { msg.header_text(":exception-type") } else { c }
        };
        let code = if code.is_empty() { "unknown" } else { code };
        let m = msg.header_text(":error-message");
        let body = if m.is_empty() { format!("[{code}]") } else { format!("[{code}] {m}") };
        return Some(GatewayFrame::Error { code: code.to_string(), body });
    }
    if msg.payload.is_empty() {
        return None;
    }
    let decoded = cbor_decode(&msg.payload).ok()?;
    let inner = decoded.map_text("payload")?;
    let json_str = match inner {
        Cbor::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
        Cbor::Text(s) => s.clone(),
        _ => return None,
    };
    serde_json::from_str::<serde_json::Value>(&json_str).ok()?;
    Some(GatewayFrame::Event(json_str))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Vector generated by running the official JS buildGatewayInputFrame
    // logic (gatewayBidiCodec.js) on this exact JSON string.
    #[test]
    fn outbound_vector_matches_official_js() {
        let json = r#"{"type":"ping","payload":{"timestamp":1}}"#;
        let frame = build_gateway_input_frame(json);
        assert_eq!(
            hex(&frame),
            "0000009700000053f46624270b3a6576656e742d7479706507000d726177496e7075744576656e740d3a636f6e74656e742d747970650700106170706c69636174696f6e2f63626f720d3a6d6573736167652d747970650700056576656e74a1677061796c6f616458297b2274797065223a2270696e67222c227061796c6f6164223a7b2274696d657374616d70223a317d7dafe94136"
        );
    }

    #[test]
    fn event_and_error_vectors_from_official_js() {
        let payload = cbor_encode(&Cbor::Map(vec![(
            Cbor::Text("payload".into()),
            Cbor::Bytes(br#"{"type":"connected","payload":{}}"#.to_vec()),
        )]));
        let frame = es_encode(
            &[
                (":event-type", "rawOutputEvent"),
                (":content-type", "application/cbor"),
                (":message-type", "event"),
            ],
            &payload,
        );
        assert_eq!(
            hex(&frame),
            "0000009000000054d8226d940b3a6576656e742d7479706507000e7261774f75747075744576656e740d3a636f6e74656e742d747970650700106170706c69636174696f6e2f63626f720d3a6d6573736167652d747970650700056576656e74a1677061796c6f616458217b2274797065223a22636f6e6e6563746564222c227061796c6f6164223a7b7d7d1d9aa43e"
        );
        let err = es_encode(
            &[
                (":message-type", "exception"),
                (":exception-type", "ValidationException"),
                (":error-message", "bad input"),
            ],
            &[],
        );
        assert_eq!(
            hex(&err),
            "0000006b0000005b777911490d3a6d6573736167652d74797065070009657863657074696f6e0f3a657863657074696f6e2d7479706507001356616c69646174696f6e457863657074696f6e0e3a6572726f722d6d65737361676507000962616420696e707574649f3629"
        );
    }

    #[test]
    fn drains_event_and_error_frames() {
        let payload = cbor_encode(&Cbor::Map(vec![(
            Cbor::Text("payload".into()),
            Cbor::Bytes(br#"{"type":"connected","payload":{}}"#.to_vec()),
        )]));
        let event = es_encode(
            &[(":event-type", "rawOutputEvent"), (":message-type", "event")],
            &payload,
        );
        let err = es_encode(
            &[(":message-type", "exception"), (":exception-type", "ValidationException"), (":error-message", "bad input")],
            &[],
        );
        let mut buf = event.clone();
        buf.extend_from_slice(&err);
        buf.extend_from_slice(&event[..7]); // trailing partial frame must wait
        let (msgs, consumed) = es_drain(&buf, 0);
        assert_eq!(msgs.len(), 2);
        assert_eq!(consumed, event.len() + err.len());
        let f = decode_gateway_frame(&msgs[0]).unwrap();
        assert_eq!(f, GatewayFrame::Event(r#"{"type":"connected","payload":{}}"#.into()));
        let e = decode_gateway_frame(&msgs[1]).unwrap();
        assert_eq!(
            e,
            GatewayFrame::Error { code: "ValidationException".into(), body: "[ValidationException] bad input".into() }
        );
        // Finish the partial frame from its own beginning.
        let (msgs2, consumed2) = es_drain(&event, 0);
        assert_eq!(consumed2, event.len());
        assert_eq!(msgs2.len(), 1);
    }

    #[test]
    fn cbor_roundtrip_all_basic_types() {
        let v = Cbor::Map(vec![
            (Cbor::Text("n".into()), Cbor::Int(-2)),
            (Cbor::Text("big".into()), Cbor::Int(1_000_000)),
            (Cbor::Text("f".into()), Cbor::Float(1.5)),
            (Cbor::Text("b".into()), Cbor::Bool(true)),
            (Cbor::Text("nil".into()), Cbor::Null),
            (Cbor::Text("bytes".into()), Cbor::Bytes(vec![1, 2, 3])),
            (Cbor::Text("arr".into()), Cbor::Array(vec![Cbor::Text("x".into()), Cbor::Int(7)])),
        ]);
        let enc = cbor_encode(&v);
        assert_eq!(cbor_decode(&enc).unwrap(), v);
    }

    #[test]
    fn cbor_indefinite_and_text_payload_decode() {
        // Indefinite-length map {"payload": indefinite bytes "ab","cd"}.
        let mut b = vec![0xbf, 0x67];
        b.extend_from_slice(b"payload");
        b.extend_from_slice(&[0x5f, 0x42, b'a', b'b', 0x42, b'c', b'd', 0xff, 0xff]);
        let v = cbor_decode(&b).unwrap();
        let p = v.map_text("payload").unwrap();
        assert_eq!(p, &Cbor::Bytes(b"abcd".to_vec()));
        // Text payload that isn't valid JSON is rejected.
        let payload = cbor_encode(&Cbor::Map(vec![(
            Cbor::Text("payload".into()),
            Cbor::Text("not json".into()),
        )]));
        let frame = es_encode(&[(":message-type", "event")], &payload);
        let (msgs, _) = es_drain(&frame, 0);
        assert_eq!(decode_gateway_frame(&msgs[0]), None);
    }

    #[test]
    fn crc32_matches_zlib() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(&[]), 0);
    }
}
