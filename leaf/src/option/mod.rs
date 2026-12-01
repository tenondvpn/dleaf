use std::env;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicU8};

use lazy_static::lazy_static;

/// 因 `TUN_TCP_CONCURRENCY` 已满而被直接关闭的 TUN TCP 连接累计数。
/// iOS / macOS 的 leaf 日志是空实现（`mobile/logger.rs` 的 `log_out`），那条 warn 看不到，
/// 所以另外用计数器暴露给宿主（`leaf::tun_tcp_rejected()`）。
pub static TUN_TCP_REJECTED: AtomicU64 = AtomicU64::new(0);

/// TUN 入口各阶段的诊断计数：utun 读到多少包、lwip 吞包是否变慢、TCP 接受/在途多少、
/// UDP 与 DNS 收到多少。全部是原子计数，不改变数据路径。卡顿时用它判断包停在哪一级。
/// 宿主通过 `leaf::tun_stats()` 取 JSON；带 `_max_ms` 的字段读出后清零（只表示上一个间隔）。
pub mod tun_stats {
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering::Relaxed};

    pub static PKT_IN: AtomicU64 = AtomicU64::new(0); // utun -> lwip 的包
    pub static BYTES_IN: AtomicU64 = AtomicU64::new(0);
    pub static PKT_OUT: AtomicU64 = AtomicU64::new(0); // lwip -> utun 的包
    pub static BYTES_OUT: AtomicU64 = AtomicU64::new(0);
    pub static IN_SEND_MAX_MS: AtomicU64 = AtomicU64::new(0); // 把包交给 lwip 的最长耗时
    pub static IN_SEND_SLOW: AtomicU64 = AtomicU64::new(0); // 其中 > 100ms 的次数
    pub static OUT_SEND_MAX_MS: AtomicU64 = AtomicU64::new(0); // 把包写回 utun 的最长耗时
    pub static OUT_SEND_SLOW: AtomicU64 = AtomicU64::new(0);
    pub static TCP_ACCEPTED: AtomicU64 = AtomicU64::new(0); // lwip 接受的 TCP 连接
    pub static TCP_ACTIVE: AtomicI64 = AtomicI64::new(0); // 在途（已接受、尚未结束）
    pub static UDP_UP: AtomicU64 = AtomicU64::new(0); // 从 lwip 收到的 UDP 数据报
    pub static UDP_DOWN: AtomicU64 = AtomicU64::new(0); // 回给 lwip 的 UDP 数据报
    pub static DNS: AtomicU64 = AtomicU64::new(0); // 其中目的端口 53 的
    pub static DNS_FAKE: AtomicU64 = AtomicU64::new(0); // 生成了假响应
    pub static DNS_ERR: AtomicU64 = AtomicU64::new(0); // 假响应失败（转为普通 UDP）
    pub static DNS_MAX_MS: AtomicU64 = AtomicU64::new(0); // 生成假响应的最长耗时
    pub static UDP_DROP443: AtomicU64 = AtomicU64::new(0); // 因 DROP_QUIC 开关被丢弃的 UDP 443 数据报

    const SLOW_MS: u64 = 100;

    /// TUN inbound 一个任务连续发送失败多少次才放弃（单次失败只计数并丢掉这个包）。
    pub const MAX_CONSECUTIVE_SEND_FAIL: u32 = 50;
    pub static SEND_FAIL_TOTAL: AtomicU64 = AtomicU64::new(0);

    static EXIT_REASON: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

    /// 记录 TUN inbound 为什么结束（哪个任务、什么错误）。只保留第一次，后面的是连带结束。
    pub fn set_exit_reason(reason: String) {
        if let Ok(mut g) = EXIT_REASON.lock() {
            if g.is_empty() {
                *g = reason;
            }
        }
    }

    /// 取走并清空上一次的退出原因（没有则为空串）。
    pub fn take_exit_reason() -> String {
        EXIT_REASON.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default()
    }

    pub fn note_in_send(ms: u64) {
        IN_SEND_MAX_MS.fetch_max(ms, Relaxed);
        if ms > SLOW_MS {
            IN_SEND_SLOW.fetch_add(1, Relaxed);
        }
    }

    pub fn note_out_send(ms: u64) {
        OUT_SEND_MAX_MS.fetch_max(ms, Relaxed);
        if ms > SLOW_MS {
            OUT_SEND_SLOW.fetch_add(1, Relaxed);
        }
    }

    pub fn json() -> String {
        format!(
            concat!(
                "{{\"pkt_in\":{},\"bytes_in\":{},\"pkt_out\":{},\"bytes_out\":{},",
                "\"in_send_max_ms\":{},\"in_send_slow\":{},\"out_send_max_ms\":{},\"out_send_slow\":{},",
                "\"tcp_acc\":{},\"tcp_act\":{},\"udp_up\":{},\"udp_down\":{},",
                "\"dns\":{},\"dns_fake\":{},\"dns_err\":{},\"dns_max_ms\":{},\"udp_drop443\":{},\"send_fail\":{}}}"
            ),
            PKT_IN.load(Relaxed),
            BYTES_IN.load(Relaxed),
            PKT_OUT.load(Relaxed),
            BYTES_OUT.load(Relaxed),
            IN_SEND_MAX_MS.swap(0, Relaxed),
            IN_SEND_SLOW.load(Relaxed),
            OUT_SEND_MAX_MS.swap(0, Relaxed),
            OUT_SEND_SLOW.load(Relaxed),
            TCP_ACCEPTED.load(Relaxed),
            TCP_ACTIVE.load(Relaxed),
            UDP_UP.load(Relaxed),
            UDP_DOWN.load(Relaxed),
            DNS.load(Relaxed),
            DNS_FAKE.load(Relaxed),
            DNS_ERR.load(Relaxed),
            DNS_MAX_MS.swap(0, Relaxed),
            UDP_DROP443.load(Relaxed),
            SEND_FAIL_TOTAL.load(Relaxed),
        )
    }
}

/// A boolean environment value: "1", "true", "yes", "on" (any case) are on; anything else, or unset, is off.
pub(crate) fn parse_flag(v: Option<&str>) -> bool {
    match v.map(|s| s.trim().to_ascii_lowercase()) {
        Some(s) => matches!(s.as_str(), "1" | "true" | "yes" | "on"),
        None => false,
    }
}

#[cfg(test)]
mod flag_tests {
    use super::parse_flag;

    #[test]
    fn the_values_the_host_apps_set_are_understood() {
        assert!(parse_flag(Some("1")));
        assert!(parse_flag(Some("true")));
        assert!(parse_flag(Some(" TRUE ")));
        assert!(parse_flag(Some("yes")));
        assert!(!parse_flag(Some("0")));
        assert!(!parse_flag(Some("false")));
        assert!(!parse_flag(Some("")));
        assert!(!parse_flag(Some("2")));
        assert!(!parse_flag(None));
    }
}

// Gets an environment variable by a key and parses as type `T` or returns
// the provided default value.
fn get_env_var_or<T>(key: &str, default: T) -> T
where
    T: FromStr,
{
    if let Ok(v) = env::var(key) {
        if let Ok(v) = v.parse::<T>() {
            return v;
        }
    }
    default
}

#[cfg(target_os = "ios")]
lazy_static! {
    /// Maximum number of proxy outbound TCP connections allowed at the same time.
    pub static ref ENDPOINT_TCP_CONCURRENCY: usize = {
        get_env_var_or("ENDPOINT_TCP_CONCURRENCY", 45)
    };

    /// Maximum number of direct outbound TCP connections allowed at the same time.
    pub static ref DIRECT_TCP_CONCURRENCY: usize = {
        get_env_var_or("DIRECT_TCP_CONCURRENCY", 64)
    };

    /// Maximum number of TUN TCP connections dispatched at the same time.
    ///
    /// 64 was too small: a live-streaming app (Huya) opens dozens of connections within seconds, the 65th and later
    /// were closed on the spot and the app reported "no network" (tun_tcp_rejected reached 824 in 30 s).  256 stays
    /// well inside lwIP's TCP PCB pool (MEMP_NUM_TCP_PCB = 512 on iOS, see lwipopts.h).
    pub static ref TUN_TCP_CONCURRENCY: usize = {
        get_env_var_or("TUN_TCP_CONCURRENCY", 256)
    };

    /// DNS cache size in the built-in DNS client.
    pub static ref DNS_CACHE_SIZE: usize = {
        get_env_var_or("DNS_CACHE_SIZE", 64)
    };
}

#[cfg(not(target_os = "ios"))]
lazy_static! {
    /// Maximum number of proxy outbound TCP connections allowed at the same time.
    pub static ref ENDPOINT_TCP_CONCURRENCY: usize = {
        get_env_var_or("ENDPOINT_TCP_CONCURRENCY", 1024)
    };

    /// Maximum number of direct outbound TCP connections allowed at the same time.
    pub static ref DIRECT_TCP_CONCURRENCY: usize = {
        get_env_var_or("DIRECT_TCP_CONCURRENCY", 1024)
    };

    /// Maximum number of TUN TCP connections dispatched at the same time.
    pub static ref TUN_TCP_CONCURRENCY: usize = {
        get_env_var_or("TUN_TCP_CONCURRENCY", 512)
    };

    /// DNS cache size in the built-in DNS client.
    pub static ref DNS_CACHE_SIZE: usize = {
        get_env_var_or("DNS_CACHE_SIZE", 512)
    };
}

lazy_static! {
    /// 丢弃应用发往 UDP 443 的数据报（YouTube/Chrome 的 QUIC），应用会回落到 TCP。
    /// 环境变量 DROP_QUIC=true 打开，默认关闭；其余 UDP（DNS、语音等）不受影响。
    /// 数据报在 TUN 入口就被丢弃，不会进入 NAT 会话，也不会经连接器发往 Hysteria2。
    /// 这是进程内只读一次的默认值；宿主需要按会话切换时用 `set_drop_quic`（见 `drop_quic()`）。
    pub static ref DROP_QUIC: bool = get_env_var_or("DROP_QUIC", false);
}

/// 运行时对 `DROP_QUIC` 的覆盖：0 = 没设置过（用环境变量）、1 = 放行 QUIC、2 = 丢弃 QUIC。
/// 环境变量在进程里只读一次；iOS 的网络扩展进程可能在两次连接之间被复用，
/// 用户在设置里改了"原生 QUIC"后必须在下一次连接立即生效，所以用这个原子量。
pub static DROP_QUIC_OVERRIDE: AtomicU8 = AtomicU8::new(0);

/// 当前是否丢弃应用的 UDP 443 数据报。每个 UDP 数据报都会调用，只做一次原子读取。
#[inline]
pub fn drop_quic() -> bool {
    match DROP_QUIC_OVERRIDE.load(std::sync::atomic::Ordering::Relaxed) {
        1 => false,
        2 => true,
        _ => *DROP_QUIC,
    }
}

#[cfg(feature = "stat")]
lazy_static! {
    pub static ref ENABLE_STATS: bool = get_env_var_or("ENABLE_STATS", false);
}

lazy_static! {
    pub static ref HTTP_USER_AGENT: String = {
        get_env_var_or(
            "HTTP_USER_AGENT",
            get_env_var_or("USER_AGENT", "".to_string()), // legacy support
        )
    };

    // The purpose is not to propagate the header, but to extract the forwarded
    // source IP. Expects only comma separated IP list and only the first IP is
    // taken as the forwarded source. Having this value customizable would benefit
    // in case you don't trust the X-Forwarded-For header but there is another header
    // which you can trust, for example the CF-Connecting-IP provided by Cloudflare.
    pub static ref HTTP_FORWARDED_HEADER: String = {
        get_env_var_or("HTTP_FORWARDED_HEADER", "X-Forwarded-For".to_string())
    };

    pub static ref LOG_CONSOLE_OUT: bool = {
        get_env_var_or("LOG_CONSOLE_OUT", false)
    };

    pub static ref LOG_NO_COLOR: bool = {
        get_env_var_or("LOG_NO_COLOR", false)
    };

    /// Uplink timeout after downlink EOF.
    pub static ref TCP_UPLINK_TIMEOUT: u64 = {
        get_env_var_or("TCP_UPLINK_TIMEOUT", 10)
    };

    /// Downlink timeout after uplink EOF.
    pub static ref TCP_DOWNLINK_TIMEOUT: u64 = {
        get_env_var_or("TCP_DOWNLINK_TIMEOUT", 10)
    };

    /// Buffer size for uplink and downlink connections, in KB.
    /// 64 KB covers a full TCP window per read/write cycle; the old 2 KB
    /// value throttled downloads by forcing thousands of tiny syscalls.
    pub static ref LINK_BUFFER_SIZE: usize = {
        get_env_var_or("LINK_BUFFER_SIZE", 64)
    };

    /// Buffer size for UDP datagrams receiving/sending, in KB.
    pub static ref DATAGRAM_BUFFER_SIZE: usize = {
        get_env_var_or("DATAGRAM_BUFFER_SIZE", 16)
    };

    pub static ref OUTBOUND_DIAL_TIMEOUT: u64 = {
        get_env_var_or("OUTBOUND_DIAL_TIMEOUT", 4)
    };

    /// Maximum outbound dial concurrency.
    pub static ref OUTBOUND_DIAL_CONCURRENCY: usize = {
        get_env_var_or("OUTBOUND_DIAL_CONCURRENCY", 1)
    };

    pub static ref ASSET_LOCATION: String = {
        let mut file = std::env::current_exe().unwrap();
        file.pop();
        get_env_var_or("ASSET_LOCATION", file.to_str().unwrap().to_string())
    };

    pub static ref CACHE_LOCATION: String = {
        get_env_var_or("CACHE_LOCATION", "".to_string())
    };

    pub static ref API_LISTEN: String = {
        get_env_var_or("API_LISTEN", "".to_string())
    };

    pub static ref ENABLE_IPV6: bool = {
        get_env_var_or("ENABLE_IPV6", false)
    };

    pub static ref PREFER_IPV6: bool = {
        get_env_var_or("PREFER_IPV6", false)
    };

    pub static ref UNSPECIFIED_BIND_ADDR: SocketAddr = {
        let default =  if *ENABLE_IPV6 {
            "[::]:0".to_string().parse().unwrap()
        } else {
            "0.0.0.0:0".to_string().parse().unwrap()
        };
        get_env_var_or("UNSPECIFIED_BIND_ADDR", default)
    };

    pub static ref OUTBOUND_BINDS: Vec<crate::proxy::OutboundBind> = {
        outbound_binds()
    };

    /// Sets the RPC service endpoint for protecting outbound sockets on Android to
    /// avoid infinite loop. The `path` is treated as a Unix domain socket endpoint.
    /// The RPC service simply listens for incoming connections, reads an int32 on
    /// each connection, treats it as the file descriptor to protect, writes back 0
    /// on success.
    pub static ref SOCKET_PROTECT_PATH: String = {
        get_env_var_or("SOCKET_PROTECT_PATH", "".to_string())
    };

    pub static ref SOCKET_PROTECT_SERVER: Option<SocketAddr> = {
        get_env_var_or("SOCKET_PROTECT_SERVER", "".to_string()).parse().ok()
    };

    pub static ref GATEWAY_MODE: bool = {
        get_env_var_or("GATEWAY_MODE", false)
    };

    /// UDP session timeout. A UDP session shall be terminated if there are no
    /// activities in this period. The timeouts are observed only when a check
    /// is happened.
    pub static ref UDP_SESSION_TIMEOUT: u64 = {
        get_env_var_or("UDP_SESSION_TIMEOUT", 30)
    };

    /// UDP session timeout check interval. The interval to check for UDP session
    /// timeouts.
    pub static ref UDP_SESSION_TIMEOUT_CHECK_INTERVAL: u64 = {
        get_env_var_or("UDP_SESSION_TIMEOUT_CHECK_INTERVAL", 10)
    };

    /// Maximum retries for a specific DNS query for the built-in DNS client.
    pub static ref MAX_DNS_RETRIES: usize = {
        get_env_var_or("MAX_DNS_RETRIES", 4)
    };

    /// Timeout for a DNS query for the built-in DNS client.
    pub static ref DNS_TIMEOUT: u64 = {
        get_env_var_or("DNS_TIMEOUT", 4)
    };

    pub static ref DEFAULT_TUN_NAME: String = {
        get_env_var_or("DEFAULT_TUN_NAME", "utun233".to_string())
    };

    pub static ref DEFAULT_TUN_IPV4_ADDR: String = {
        get_env_var_or("DEFAULT_TUN_IPV4_ADDR", "240.255.0.2".to_string())
    };

    pub static ref DEFAULT_TUN_IPV4_GW: String = {
        get_env_var_or("DEFAULT_TUN_IPV4_GW", "240.255.0.1".to_string())
    };

    pub static ref DEFAULT_TUN_IPV4_MASK: String = {
        get_env_var_or("DEFAULT_TUN_IPV4_MASK", "255.255.255.0".to_string())
    };

    /// DNS servers assigned to the auto-created TUN adapter.  These must be
    /// reachable from the physical NIC, because the TUN captures all traffic but
    /// the adapter's DNS lookups are routed to the bypass rules the embedder
    /// installs.  Defaults to China-reachable resolvers rather than 8.8.8.8,
    /// which many networks blackhole.
    pub static ref DEFAULT_TUN_DNS: String = {
        get_env_var_or("DEFAULT_TUN_DNS", "223.5.5.5,114.114.114.114".to_string())
    };

    pub static ref DEFAULT_TUN_IPV6_ADDR: String = {
        get_env_var_or("DEFAULT_TUN_IPV6_ADDR", "2001:2::2".to_string())
    };

    pub static ref DEFAULT_TUN_IPV6_GW: String = {
        get_env_var_or("DEFAULT_TUN_IPV6_GW", "2001:2::1".to_string())
    };

    pub static ref DEFAULT_TUN_IPV6_PREFIXLEN: i32 = {
        get_env_var_or("DEFAULT_TUN_IPV6_PREFIXLEN", 64)
    };

    /// When true, dleaf routes same-country destinations to PAC_DIRECT_TAG before
    /// config rules, bypassing VPN / p2pconnector outbounds.
    pub static ref PAC_MODE: bool = {
        // Every host app sets PAC_MODE=1 (iOS, macOS, Android, Windows); a plain bool parse only accepts
        // "true"/"false", so "1" silently left the built-in PAC off.
        parse_flag(env::var("PAC_MODE").ok().as_deref())
    };

    /// ISO country code for the client (e.g. CN, US). Required when PAC_MODE is on.
    pub static ref LOCAL_COUNTRY: String = {
        get_env_var_or("LOCAL_COUNTRY", "".to_string())
    };

    /// Outbound tag used for PAC same-country direct forwarding.
    pub static ref PAC_DIRECT_TAG: String = {
        get_env_var_or("PAC_DIRECT_TAG", "Direct".to_string())
    };
}

/// 内置 DNS 客户端是否改走本机 SOCKS5 入站（`DNS_VIA_SOCKS=127.0.0.1:1088`）。
///
/// 默认不设置：dns-server 的查询仍是本地网络上的明文 UDP，在被污染的网络里答案会被伪造。设置后，
/// 每次查询改成 TCP DNS，经 leaf 自己的 SOCKS5 入站进入路由，由 `PORT-RANGE, 53-53, SS` 之类的规则
/// 送进代理隧道。只有配置里确实有 SOCKS 入站的宿主才应该设置（iOS 的 LeafPlanner 写了 socks-port）。
pub fn dns_via_socks() -> Option<std::net::SocketAddr> {
    lazy_static! {
        static ref V: Option<std::net::SocketAddr> = std::env::var("DNS_VIA_SOCKS")
            .ok()
            .and_then(|v| v.trim().parse().ok());
    }
    *V
}

/// FLOW_LOG=1：把最近的连接（域名/IP、端口、走向、判定原因、耗时、字节）记进内存环形缓冲，宿主用
/// `leaf::flow_log_drain()` 取走。默认关闭，关闭时数据路径上只多一次布尔判断。
pub fn flow_log_on() -> bool {
    lazy_static! {
        static ref V: bool = parse_flag(std::env::var("FLOW_LOG").ok().as_deref());
    }
    *V
}

/// 环形缓冲最多保留多少条（默认 2000，每条约 150 字节）。
pub fn flow_log_cap() -> usize {
    lazy_static! {
        static ref V: usize = std::env::var("FLOW_LOG_CAP").ok().and_then(|v| v.parse().ok()).unwrap_or(2000);
    }
    *V
}

/// 设置 DNS_DOT=1 后，DnsClient 对每个 dns-server 先直连 853 端口做 DoT（加密，不会被本地网络投毒），
/// 成功就不进隧道；失败才退回 DNS_VIA_SOCKS 的隧道 TCP DNS（没设置则退回明文 UDP）。
pub fn dns_dot() -> bool {
    lazy_static! {
        static ref V: bool = std::env::var("DNS_DOT").map(|v| v.trim() == "1").unwrap_or(false);
    }
    *V
}

/// DoT 的端口，默认 853。只有测试需要改它（本地假服务器绑不了 853）。
pub fn dns_dot_port() -> u16 {
    lazy_static! {
        static ref V: u16 = std::env::var("DNS_DOT_PORT").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(853);
    }
    *V
}

/// DoT 先发，这么多毫秒内还没有答案，隧道 TCP DNS 就并行加入（两路继续等，谁先成功用谁）。默认 300。
/// 不再等所有 DoT 尝试超时（3 秒）才开始走隧道。
pub fn dns_tunnel_delay_ms() -> u64 {
    lazy_static! {
        static ref V: u64 = std::env::var("DNS_TUNNEL_DELAY_MS").ok().and_then(|v| v.trim().parse().ok()).unwrap_or(300);
    }
    *V
}

/// DNS_TUNNEL_EXTRA（逗号分隔的 IPv4）：DoT 对 dns-server 全部失败后，隧道 TCP DNS 在 dns-server 之外额外询问的服务器。
pub fn dns_tunnel_extra() -> Vec<std::net::SocketAddr> {
    lazy_static! {
        static ref V: Vec<std::net::SocketAddr> = std::env::var("DNS_TUNNEL_EXTRA")
            .unwrap_or_default()
            .split(',')
            .filter_map(|v| v.trim().parse::<std::net::IpAddr>().ok())
            .map(|ip| std::net::SocketAddr::new(ip, 53))
            .collect();
    }
    V.clone()
}

pub fn outbound_binds() -> Vec<crate::proxy::OutboundBind> {
    let binds = get_env_var_or("OUTBOUND_INTERFACE", "0.0.0.0,::".to_string());
    let mut outbound_binds = Vec::new();
    for item in binds.split(',').map(str::trim) {
        if item.is_empty() {
            continue;
        }
        if let Ok(addr) = crate::common::net::parse_bind_addr(item) {
            outbound_binds.push(crate::proxy::OutboundBind::Ip(addr));
        } else {
            outbound_binds.push(crate::proxy::OutboundBind::Interface(item.to_owned()));
        }
    }
    outbound_binds
}
