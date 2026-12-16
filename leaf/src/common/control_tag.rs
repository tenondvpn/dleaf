use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 4-byte magic prefix for in-band server-to-client control frames injected at
/// the start of a proxied TCP stream's downlink:
///   [4B "P2PC"][4B big-endian length][UTF-8 JSON payload]
pub const CONTROL_TAG_MAGIC: [u8; 4] = *b"P2PC";
const MAX_CONTROL_PAYLOAD: usize = 64 * 1024;
const MAX_QUEUED_EVENTS: usize = 64;
const ACK_HEARTBEAT_INTERVAL_SEC: u64 = 15;

static CONTROL_EVENTS: OnceLock<Mutex<VecDeque<String>>> = OnceLock::new();

fn control_events() -> &'static Mutex<VecDeque<String>> {
    CONTROL_EVENTS.get_or_init(|| Mutex::new(VecDeque::with_capacity(16)))
}

struct AckState {
    /// Exact user_id (40-char hex address matching state_server).
    user_id: String,
    /// Latest handled timestamp per control message type (e.g. "vip_status" -> 1765777724).
    last_ts: HashMap<String, i64>,
    /// True right after receiving a new control event so the very next TCP init_info sends ACK immediately.
    dirty: bool,
    /// Unix seconds when ACK was last embedded into init_info.
    last_sent_sec: u64,
}

static ACK_STATE: OnceLock<Mutex<AckState>> = OnceLock::new();

fn ack_state() -> &'static Mutex<AckState> {
    ACK_STATE.get_or_init(|| {
        Mutex::new(AckState {
            user_id: String::new(),
            last_ts: HashMap::new(),
            dirty: false,
            last_sent_sec: 0,
        })
    })
}

/// Sets the exact user_id (40-char hex address) embedded into init_info field 30.
pub fn set_user_id(uid: String) {
    let trimmed = uid.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut st) = ack_state().lock() {
        if st.user_id != trimmed {
            st.user_id = trimmed;
            st.dirty = true;
        }
    }
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn extract_json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_json_i64_field(json: &str, key: &str) -> Option<i64> {
    let needle = format!("\"{}\"", key);
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    let num_end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    rest[..num_end].parse::<i64>().ok()
}

fn encode_varint(mut v: usize, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7F) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Returns encoded protobuf field 30 (`ControlAck`, wire type Bytes = 2, tag = 0xF2 0x01)
/// to append to `init_info` when:
///   1. A new control event was just received (`dirty == true`), OR
///   2. At least 15 seconds have elapsed since the last ACK heartbeat.
pub fn take_init_info_ack_field() -> Option<Vec<u8>> {
    let now = now_unix_sec();
    let mut st = ack_state().lock().ok()?;
    if !st.dirty && now.saturating_sub(st.last_sent_sec) < ACK_HEARTBEAT_INTERVAL_SEC {
        return None;
    }
    st.dirty = false;
    st.last_sent_sec = now;

    let mut json = String::with_capacity(96);
    json.push('{');
    let mut first = true;
    if !st.user_id.is_empty() {
        json.push_str("\"_u\":\"");
        json.push_str(&st.user_id);
        json.push('"');
        first = false;
    }
    for (k, v) in st.last_ts.iter() {
        if !first {
            json.push(',');
        }
        first = false;
        json.push('"');
        json.push_str(k);
        json.push_str("\":");
        json.push_str(&v.to_string());
    }
    json.push('}');

    let bytes = json.as_bytes();
    let mut out = Vec::with_capacity(2 + 5 + bytes.len());
    // Protobuf field 30, wire type 2 (length-delimited): (30 << 3) | 2 = 242 = 0xF2 0x01
    out.push(0xF2);
    out.push(0x01);
    encode_varint(bytes.len(), &mut out);
    out.extend_from_slice(bytes);
    Some(out)
}

/// Enqueues a parsed control JSON payload for the host app (Windows/Android/iOS) to consume,
/// and marks its `(type, ts)` for immediate ACK in the next TCP `init_info`.
pub fn push_event(msg: String) {
    if let (Some(mtype), Some(ts)) = (
        extract_json_string_field(&msg, "type"),
        extract_json_i64_field(&msg, "ts"),
    ) {
        if !mtype.is_empty() && ts > 0 {
            if let Ok(mut st) = ack_state().lock() {
                let entry = st.last_ts.entry(mtype).or_insert(0);
                if ts > *entry {
                    *entry = ts;
                }
                st.dirty = true;
            }
        }
    }
    if let Ok(mut q) = control_events().lock() {
        while q.len() >= MAX_QUEUED_EVENTS {
            q.pop_front();
        }
        q.push_back(msg);
    }
}

/// Pops the oldest control JSON payload, if any.
pub fn pop_event() -> Option<String> {
    control_events().lock().ok().and_then(|mut q| q.pop_front())
}

enum ParseState {
    ReadingMagic { buf: [u8; 4], filled: usize },
    ReadingLen { buf: [u8; 4], filled: usize },
    ReadingPayload { buf: Vec<u8>, target: usize },
    Passthrough { prefix: Vec<u8>, offset: usize },
}

/// Wraps a proxied outbound `AsyncRead + AsyncWrite` stream and transparently
/// strips any leading `P2PC` control frames before business data reaches the
/// local application. On non-tagged streams, the very first non-matching byte
/// transitions immediately to zero-overhead `Passthrough`.
pub struct ControlTagStream<T> {
    inner: T,
    state: ParseState,
}

impl<T> ControlTagStream<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            state: ParseState::ReadingMagic {
                buf: [0u8; 4],
                filled: 0,
            },
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ControlTagStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.state {
                ParseState::Passthrough { prefix, offset } => {
                    if *offset < prefix.len() {
                        let avail = prefix.len() - *offset;
                        let n = avail.min(buf.remaining());
                        buf.put_slice(&prefix[*offset..*offset + n]);
                        *offset += n;
                        if *offset >= prefix.len() {
                            prefix.clear();
                            prefix.shrink_to_fit();
                            *offset = 0;
                        }
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                ParseState::ReadingMagic { buf: m, filled } => {
                    let mut tmp = [0u8; 4];
                    let need = 4 - *filled;
                    let mut rb = ReadBuf::new(&mut tmp[..need]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                // EOF before 4 bytes: flush any partial bytes as passthrough.
                                if *filled > 0 {
                                    let prefix = m[..*filled].to_vec();
                                    this.state = ParseState::Passthrough { prefix, offset: 0 };
                                    continue;
                                }
                                return Poll::Ready(Ok(()));
                            }
                            m[*filled..*filled + n].copy_from_slice(&tmp[..n]);
                            *filled += n;
                            if m[..*filled] != CONTROL_TAG_MAGIC[..*filled] {
                                let prefix = m[..*filled].to_vec();
                                this.state = ParseState::Passthrough { prefix, offset: 0 };
                                continue;
                            }
                            if *filled == 4 {
                                this.state = ParseState::ReadingLen {
                                    buf: [0u8; 4],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
                ParseState::ReadingLen { buf: l, filled } => {
                    let mut tmp = [0u8; 4];
                    let need = 4 - *filled;
                    let mut rb = ReadBuf::new(&mut tmp[..need]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                this.state = ParseState::Passthrough {
                                    prefix: Vec::new(),
                                    offset: 0,
                                };
                                return Poll::Ready(Ok(()));
                            }
                            l[*filled..*filled + n].copy_from_slice(&tmp[..n]);
                            *filled += n;
                            if *filled == 4 {
                                let len = u32::from_be_bytes(*l) as usize;
                                if len == 0 || len > MAX_CONTROL_PAYLOAD {
                                    this.state = ParseState::Passthrough {
                                        prefix: Vec::new(),
                                        offset: 0,
                                    };
                                    continue;
                                }
                                this.state = ParseState::ReadingPayload {
                                    buf: Vec::with_capacity(len),
                                    target: len,
                                };
                            }
                        }
                    }
                }
                ParseState::ReadingPayload { buf: p, target } => {
                    let need = (*target - p.len()).min(4096);
                    let mut tmp = [0u8; 4096];
                    let mut rb = ReadBuf::new(&mut tmp[..need]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                this.state = ParseState::Passthrough {
                                    prefix: Vec::new(),
                                    offset: 0,
                                };
                                return Poll::Ready(Ok(()));
                            }
                            p.extend_from_slice(&tmp[..n]);
                            if p.len() == *target {
                                if let Ok(s) = String::from_utf8(std::mem::take(p)) {
                                    push_event(s);
                                }
                                // Loop to check for another control frame or start passthrough.
                                this.state = ParseState::ReadingMagic {
                                    buf: [0u8; 4],
                                    filled: 0,
                                };
                            }
                        }
                    }
                }
            }
        }
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ControlTagStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
