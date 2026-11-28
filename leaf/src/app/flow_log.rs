//! A small in-memory record of recent connections: what was asked for, where it was sent and why, how long it took.
//!
//! iOS/macOS leaf has no usable log output, so the host drains this through `leaf::flow_log_drain()` and writes it into
//! its own log.  It is a ring buffer: when full the oldest record is dropped, memory is bounded
//! (`FLOW_LOG_CAP` records, a few hundred bytes each), and nothing is recorded unless `FLOW_LOG=1` is set.
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use lazy_static::lazy_static;

use crate::option;
use crate::session::{Session, SocksAddr};

pub struct FlowRecord {
    /// Milliseconds since the Unix epoch when the connection was routed.
    pub at_ms: u64,
    pub network: &'static str,
    /// The domain asked for, or the IP when the app dialled an IP.
    pub host: String,
    pub port: u16,
    /// Outbound tag the route resolved to (Direct / SS ...).
    pub route: String,
    /// Which step decided: rule, pac-site, pac-geoip-ip, pac-geoip-resolved, rule-by-resolved-ip, default.
    pub why: &'static str,
    /// Time spent deciding the route (includes the DNS lookup of routing-domain-resolve).
    pub route_ms: u64,
    /// Connect + handshake of the outbound, None while pending or when it failed.
    pub connect_ms: Option<u64>,
    pub ok: bool,
    pub up: u64,
    pub down: u64,
    /// Time of the real DNS lookup that preceded this connection (None = answered from the cache / an IP literal).
    pub dns_ms: Option<u64>,
    /// "dot" / "tunnel" / "udp" / "fail" / "cache".
    pub dns_how: &'static str,
}

lazy_static! {
    static ref RING: Mutex<VecDeque<FlowRecord>> = Mutex::new(VecDeque::new());
    /// host -> (how the last real lookup went: milliseconds, which stage answered).  Small and bounded; filled by
    /// DnsClient, read when the connection to that host is recorded, so "slow DNS" and "slow network" can be told apart.
    static ref DNS_NOTES: Mutex<std::collections::HashMap<String, (u64, &'static str)>> = Mutex::new(std::collections::HashMap::new());
}

/// Called by the DNS client after a lookup that actually went to a server (not a cache hit).  `how` is
/// "dot" / "tunnel" / "udp" / "fail".
pub fn note_dns(host: &str, ms: u64, how: &'static str) {
    if !enabled() {
        return;
    }
    let mut m = DNS_NOTES.lock().unwrap();
    if m.len() > 512 {
        m.clear();
    }
    m.insert(host.to_string(), (ms, how));
}

fn take_dns(host: &str) -> (Option<u64>, &'static str) {
    match DNS_NOTES.lock().unwrap().remove(host) {
        Some((ms, how)) => (Some(ms), how),
        None => (None, "cache"),
    }
}

pub fn enabled() -> bool {
    option::flow_log_on()
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn host_of(dest: &SocksAddr) -> String {
    match dest.ip() {
        Some(ip) if !dest.is_domain() => ip.to_string(),
        _ => dest.host(),
    }
}

/// Records one connection.  Cheap when disabled (one atomic-ish bool read).
pub fn record(sess: &Session, route: &str, why: &'static str, route_ms: u64, connect_ms: Option<u64>, ok: bool) {
    record_with_bytes(sess, route, why, route_ms, connect_ms, ok, 0, 0);
}

pub fn record_with_bytes(
    sess: &Session,
    route: &str,
    why: &'static str,
    route_ms: u64,
    connect_ms: Option<u64>,
    ok: bool,
    up: u64,
    down: u64,
) {
    if !enabled() {
        return;
    }
    let host = host_of(&sess.destination);
    let (dns_ms, dns_how) = take_dns(&host);
    let rec = FlowRecord {
        at_ms: now_ms(),
        network: if matches!(sess.network, crate::session::Network::Udp) { "udp" } else { "tcp" },
        host,
        port: sess.destination.port(),
        route: route.to_string(),
        why,
        route_ms,
        connect_ms,
        ok,
        up,
        down,
        dns_ms,
        dns_how,
    };
    let mut ring = RING.lock().unwrap();
    while ring.len() >= option::flow_log_cap() {
        ring.pop_front();
    }
    ring.push_back(rec);
}

/// Takes every record out and returns them as JSON lines (one object per line).  The buffer is emptied, so each
/// record is reported once.
pub fn drain() -> String {
    let taken: Vec<FlowRecord> = {
        let mut ring = RING.lock().unwrap();
        ring.drain(..).collect()
    };
    let mut out = String::new();
    for r in taken {
        out.push_str(&format!(
            "{{\"t\":{},\"net\":\"{}\",\"host\":\"{}\",\"port\":{},\"route\":\"{}\",\"why\":\"{}\",\"route_ms\":{},\"connect_ms\":{},\"ok\":{},\"up\":{},\"down\":{},\"dns_ms\":{},\"dns\":\"{}\"}}\n",
            r.at_ms,
            r.network,
            json_escape(&r.host),
            r.port,
            json_escape(&r.route),
            r.why,
            r.route_ms,
            r.connect_ms.map(|v| v.to_string()).unwrap_or_else(|| "null".to_string()),
            r.ok,
            r.up,
            r.down,
            r.dns_ms.map(|v| v.to_string()).unwrap_or_else(|| "null".to_string()),
            r.dns_how,
        ));
    }
    out
}

pub fn len() -> usize {
    RING.lock().unwrap().len()
}

fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push(' '),
            c => o.push(c),
        }
    }
    o
}
