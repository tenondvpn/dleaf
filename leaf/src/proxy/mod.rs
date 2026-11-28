use std::ffi::CString;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures::future::select_ok;
use futures::stream::Stream;
use futures::TryFutureExt;
use log::*;
use socket2::SockRef;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::time::timeout;

#[cfg(unix)]
use std::os::unix::io::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(windows)]
use winapi::um::winsock2::{setsockopt, WSAGetLastError};
#[cfg(any(target_os = "android", target_os = "ios"))]
use {
    std::os::unix::io::RawFd, tokio::io::AsyncReadExt, tokio::io::AsyncWriteExt,
    tokio::net::UnixStream,
};

use crate::{
    app::SyncDnsClient,
    common::resolver::Resolver,
    option,
    session::{DatagramSource, Session, SocksAddr},
};

pub mod datagram;
pub mod inbound;
pub mod outbound;

pub mod null;

#[cfg(any(feature = "inbound-amux", feature = "outbound-amux"))]
pub mod amux;
#[cfg(any(feature = "inbound-chain", feature = "outbound-chain"))]
pub mod chain;
#[cfg(feature = "outbound-direct")]
pub mod direct;
#[cfg(feature = "outbound-drop")]
pub mod drop;
#[cfg(feature = "outbound-failover")]
pub mod failover;
#[cfg(feature = "inbound-http")]
pub mod http;
#[cfg(any(feature = "inbound-quic", feature = "outbound-quic"))]
pub mod quic;
#[cfg(feature = "outbound-redirect")]
pub mod redirect;
#[cfg(feature = "outbound-select")]
pub mod select;
#[cfg(any(feature = "inbound-shadowsocks", feature = "outbound-shadowsocks"))]
pub mod shadowsocks;
#[cfg(any(feature = "inbound-socks", feature = "outbound-socks"))]
pub mod socks;
#[cfg(feature = "outbound-static")]
pub mod r#static;
#[cfg(feature = "outbound-tls")]
pub mod tls;
#[cfg(any(feature = "inbound-trojan", feature = "outbound-trojan"))]
pub mod trojan;
#[cfg(feature = "outbound-tryall")]
pub mod tryall;
#[cfg(all(
    feature = "inbound-tun",
    any(
        target_os = "ios",
        target_os = "android",
        target_os = "macos",
        target_os = "linux",
        target_os = "windows"
    )
))]
pub mod tun;
#[cfg(any(feature = "inbound-ws", feature = "outbound-ws"))]
pub mod ws;

#[cfg(windows)]
static WINDOWS_INTERFACE_BIND_LOGGED: AtomicBool = AtomicBool::new(false);

fn is_fake_dns_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
        }
        IpAddr::V6(_) => false,
    }
}

pub use datagram::{
    SimpleInboundDatagram, SimpleInboundDatagramRecvHalf, SimpleInboundDatagramSendHalf,
    SimpleOutboundDatagram, SimpleOutboundDatagramRecvHalf, SimpleOutboundDatagramSendHalf,
};

#[derive(Error, Debug)]
pub enum ProxyError {
    #[error(transparent)]
    DatagramWarn(anyhow::Error),
    #[error(transparent)]
    DatagramFatal(anyhow::Error),
}

pub type ProxyResult<T> = std::result::Result<T, ProxyError>;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum DatagramTransportType {
    Stream,
    Datagram,
    Undefined,
}

pub trait Tag {
    fn tag(&self) -> &String;
}

pub trait Color {
    fn color(&self) -> colored::Color;
}

#[derive(Debug)]
pub enum OutboundBind {
    Ip(SocketAddr),
    Interface(String),
}

#[cfg(any(target_os = "android", target_os = "ios"))]
async fn protect_socket(fd: RawFd) -> io::Result<()> {
    // TODO Warns about empty protect path?
    if let Some(addr) = &*option::SOCKET_PROTECT_SERVER {
        let mut stream = TcpStream::connect(addr).await?;
        stream.write_i32(fd as i32).await?;
        if stream.read_i32().await? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("failed to protect outbound socket {}", fd),
            ));
        }
    }
    if !option::SOCKET_PROTECT_PATH.is_empty() {
        let mut stream = UnixStream::connect(&*option::SOCKET_PROTECT_PATH).await?;
        stream.write_i32(fd as i32).await?;
        if stream.read_i32().await? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("failed to protect outbound socket {}", fd),
            ));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
trait BindSocket: AsRawFd {
    fn bind(&self, bind_addr: &SocketAddr) -> io::Result<()>;
}

#[cfg(windows)]
trait BindSocket: AsRawSocket {
    fn bind(&self, bind_addr: &SocketAddr) -> io::Result<()>;
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
trait BindSocket {
    fn bind(&self, bind_addr: &SocketAddr) -> io::Result<()>;
}

impl BindSocket for TcpSocket {
    fn bind(&self, bind_addr: &SocketAddr) -> io::Result<()> {
        self.bind(bind_addr.to_owned())
    }
}

impl BindSocket for socket2::Socket {
    fn bind(&self, bind_addr: &SocketAddr) -> io::Result<()> {
        self.bind(&bind_addr.to_owned().into())
    }
}

pub struct TcpListener {
    inner: tokio::net::TcpListener,
}

impl TcpListener {
    pub async fn bind(addr: &SocketAddr) -> io::Result<Self> {
        Ok(Self {
            inner: tokio::net::TcpListener::bind(addr).await?,
        })
    }

    pub async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        let (stream, addr) = self.inner.accept().await?;
        apply_socket_opts(&stream)?;
        Ok((stream, addr))
    }
}

#[cfg(windows)]
fn bind_socket_to_windows_interface<T: AsRawSocket>(
    socket: &T,
    iface: &str,
    indicator: &SocketAddr,
) -> io::Result<u32> {
    const IPPROTO_IP: i32 = 0;
    const IPPROTO_IPV6: i32 = 41;
    const IP_UNICAST_IF: i32 = 31;
    const IPV6_UNICAST_IF: i32 = 31;

    let index = crate::common::cmd::get_interface_index(iface).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("resolve Windows interface {} failed: {}", iface, e),
        )
    })?;

    let (level, optname, value) = match indicator {
        SocketAddr::V4(..) => (IPPROTO_IP, IP_UNICAST_IF, index.to_be()),
        SocketAddr::V6(..) => (IPPROTO_IPV6, IPV6_UNICAST_IF, index),
    };

    let ret = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            optname,
            &value as *const u32 as *const i8,
            std::mem::size_of::<u32>() as i32,
        )
    };
    if ret == -1 {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }

    trace!("socket bind Windows interface {} ({})", iface, index);
    Ok(index)
}

#[cfg(unix)]
async fn bind_socket<T: BindSocket + AsRawFd>(socket: &T, indicator: &SocketAddr) -> io::Result<()> {
    match indicator.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => {
            socket.bind(&SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 0).into())?;
            trace!("socket bind loopback v4");
            return Ok(());
        }
        IpAddr::V6(v6) if v6.is_loopback() => {
            socket.bind(&SocketAddrV6::new("::1".parse().unwrap(), 0, 0, 0).into())?;
            trace!("socket bind loopback v6");
            return Ok(());
        }
        _ => {}
    }
    let mut last_err = None;
    let outbound_binds = option::outbound_binds();
    for bind in outbound_binds.iter() {
        match bind {
            OutboundBind::Interface(iface) => {
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                unsafe {
                    let ifa = CString::new(iface.as_bytes()).unwrap();
                    let ifidx: libc::c_uint = libc::if_nametoindex(ifa.as_ptr());
                    if ifidx == 0 {
                        last_err = Some(io::Error::last_os_error());
                        continue;
                    }

                    let ret = match indicator {
                        SocketAddr::V4(..) => {
                            // https://github.com/apple/darwin-xnu/blob/8f02f2a044b9bb1ad951987ef5bab20ec9486310/bsd/netinet/in.h#L484
                            const IP_BOUND_IF: libc::c_int = 25;
                            libc::setsockopt(
                                socket.as_raw_fd(),
                                libc::IPPROTO_IP,
                                IP_BOUND_IF,
                                &ifidx as *const _ as *const libc::c_void,
                                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                            )
                        }
                        SocketAddr::V6(..) => {
                            // https://github.com/apple/darwin-xnu/blob/8f02f2a044b9bb1ad951987ef5bab20ec9486310/bsd/netinet6/in6.h#L692
                            const IPV6_BOUND_IF: libc::c_int = 125;
                            libc::setsockopt(
                                socket.as_raw_fd(),
                                libc::IPPROTO_IPV6,
                                IPV6_BOUND_IF,
                                &ifidx as *const _ as *const libc::c_void,
                                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                            )
                        }
                    };
                    if ret == -1 {
                        last_err = Some(io::Error::last_os_error());
                        continue;
                    }
                    trace!("socket bind {}", iface);
                    return Ok(());
                }
                #[cfg(target_os = "linux")]
                unsafe {
                    let ifa = CString::new(iface.as_bytes()).unwrap();
                    let ret = libc::setsockopt(
                        socket.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_BINDTODEVICE,
                        ifa.as_ptr() as *const libc::c_void,
                        ifa.as_bytes().len() as libc::socklen_t,
                    );
                    if ret == -1 {
                        last_err = Some(io::Error::last_os_error());
                        continue;
                    }
                    trace!("socket bind {}", iface);
                    return Ok(());
                }
                #[cfg(target_os = "windows")]
                {
                    match bind_socket_to_windows_interface(socket, iface, indicator) {
                        Ok(index) => {
                            if !WINDOWS_INTERFACE_BIND_LOGGED.swap(true, Ordering::Relaxed) {
                                info!(
                                    "Windows outbound socket binding active: interface {} ({})",
                                    iface, index
                                );
                            } else {
                                trace!(
                                    "socket bound to Windows interface {} ({}) for {}",
                                    iface,
                                    index,
                                    indicator
                                );
                            }
                            return Ok(());
                        }
                        Err(e) => {
                            last_err = Some(e);
                            continue;
                        }
                    }
                }
                #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "linux", windows)))]
                {
                    return Err(io::Error::new(
                        io::ErrorKind::Other,
                        "binding to interface is not supported on this platform",
                    ));
                }
            }
            OutboundBind::Ip(addr) => {
                if (addr.is_ipv4() && indicator.is_ipv4())
                    || (addr.is_ipv6() && indicator.is_ipv6())
                {
                    if let Err(e) = socket.bind(addr) {
                        last_err = Some(e);
                        continue;
                    }
                    trace!("socket bind {}", addr);
                    return Ok(());
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not bind to any address or interface",
        )
    }))
}

#[cfg(windows)]
async fn bind_socket<T: BindSocket + AsRawSocket>(socket: &T, indicator: &SocketAddr) -> io::Result<()> {
    match indicator.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => {
            socket.bind(&SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 0).into())?;
            trace!("socket bind loopback v4");
            return Ok(());
        }
        IpAddr::V6(v6) if v6.is_loopback() => {
            socket.bind(&SocketAddrV6::new("::1".parse().unwrap(), 0, 0, 0).into())?;
            trace!("socket bind loopback v6");
            return Ok(());
        }
        _ => {}
    }
    let mut last_err = None;
    let outbound_binds = option::outbound_binds();
    for bind in outbound_binds.iter() {
        match bind {
            OutboundBind::Interface(iface) => match bind_socket_to_windows_interface(socket, iface, indicator) {
                Ok(index) => {
                    if !WINDOWS_INTERFACE_BIND_LOGGED.swap(true, Ordering::Relaxed) {
                        info!(
                            "Windows outbound socket binding active: interface {} ({})",
                            iface, index
                        );
                    } else {
                        trace!(
                            "socket bound to Windows interface {} ({}) for {}",
                            iface,
                            index,
                            indicator
                        );
                    }
                    return Ok(());
                }
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            },
            OutboundBind::Ip(addr) => {
                if (addr.is_ipv4() && indicator.is_ipv4())
                    || (addr.is_ipv6() && indicator.is_ipv6())
                {
                    if let Err(e) = socket.bind(addr) {
                        last_err = Some(e);
                        continue;
                    }
                    trace!("socket bind {}", addr);
                    return Ok(());
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not bind to any address or interface",
        )
    }))
}

fn is_loopback_proxy_host(host: &str) -> bool {
    host == "127.0.0.1" || host == "localhost" || host == "::1"
}

fn udp_bind_indicator(sess_source: &SocketAddr, proxy_host: Option<&str>) -> SocketAddr {
    if proxy_host.map(is_loopback_proxy_host).unwrap_or(false) {
        // Match TCP dial to local connector: bind loopback so OUTBOUND_INTERFACE
        // (PAC/IP_BOUND_IF) does not send 127.0.0.1 traffic out en0.
        return SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    }
    *sess_source
}

// New UDP socket.
pub async fn new_udp_socket(indicator: &SocketAddr) -> io::Result<UdpSocket> {
    new_udp_socket_with_proxy(indicator, None).await
}

async fn new_udp_socket_with_proxy(
    indicator: &SocketAddr,
    proxy_host: Option<&str>,
) -> io::Result<UdpSocket> {
    use socket2::{Domain, Socket, Type};
    let loopback_proxy = proxy_host.map(is_loopback_proxy_host).unwrap_or(false);
    let socket = if loopback_proxy || indicator.ip().is_loopback() {
        // Local connector is IPv4 loopback; avoid IPv6 dual-stack bind quirks on iOS.
        Socket::new(Domain::IPV4, Type::DGRAM, None)?
    } else if *option::ENABLE_IPV6 {
        // Dual-stack socket.
        // FIXME Windows IPV6_V6ONLY?
        Socket::new(Domain::IPV6, Type::DGRAM, None)?
    } else {
        match indicator {
            SocketAddr::V4(..) => Socket::new(Domain::IPV4, Type::DGRAM, None)?,
            SocketAddr::V6(..) => Socket::new(Domain::IPV6, Type::DGRAM, None)?,
        }
    };
    socket.set_nonblocking(true)?;

    // On Windows, OUTBOUND_INTERFACE may be set to a physical NIC index to force
    // TCP connects away from the TUN. For UDP we normally bind to 0.0.0.0 so that
    // responses from any interface (including the TUN) can be received, and let
    // IP_UNICAST_IF steer the source. That steering must NOT be applied when the
    // proxy is the local connector: bind_socket would push IP_UNICAST_IF=physical
    // onto a socket that then sends to 127.0.0.1, which drops all connector UDP.
    // Only a loopback PROXY (local connector) should bind the loopback indicator.
    // A loopback source with a public proxy must bind 0.0.0.0 (see the non-Windows
    // branch below) or sendto to the public proxy fails with EINVAL.
    #[cfg(target_os = "windows")]
    if loopback_proxy {
        bind_socket(&socket, indicator).await?;
    } else {
        bind_socket(&socket, &*option::UNSPECIFIED_BIND_ADDR).await?;
    }

    // Bind only to a loopback indicator when the PROXY itself is loopback (local
    // connector). A loopback *source* (e.g. a datagram from the local SOCKS inbound
    // on 127.0.0.1) must NOT cause a loopback bind: the outbound socket then cannot
    // sendto a public proxy and fails with EINVAL (code 22). In that case bind the
    // unspecified address and protect normally, exactly like a TUN-sourced datagram.
    #[cfg(not(target_os = "windows"))]
    if loopback_proxy {
        bind_socket(&socket, indicator).await?;
    } else if *option::ENABLE_IPV6 {
        bind_socket(&socket, &*option::UNSPECIFIED_BIND_ADDR).await?;
    } else {
        // Android/iOS: bind_socket requires non-empty outbound_binds for non-loopback
        // addresses. Android doesn't configure OUTBOUND_INTERFACE in SS mode, so
        // outbound_binds is empty and bind_socket returns an error. Instead, bind
        // directly to INADDR_ANY:0 — the OS assigns source address/port, and
        // protect_socket (below) ensures the packet routes via the physical NIC.
        #[cfg(any(target_os = "android", target_os = "ios"))]
        socket.bind(&SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).into())?;
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        bind_socket(&socket, indicator).await?;
    }

    // Protect must be skipped ONLY when the proxy is the local loopback connector.
    // A loopback *source* (SOCKS inbound) still sends to a public proxy, so that
    // socket MUST be protected or it routes back into the tunnel and never egresses.
    #[cfg(any(target_os = "android", target_os = "ios"))]
    if loopback_proxy {
        trace!(
            "[LEAF-PERF][PROXY][UDP] skip protect for loopback proxy {}",
            proxy_host.unwrap_or("127.0.0.1")
        );
    } else {
        protect_socket(socket.as_raw_fd()).await?;
    }

    UdpSocket::from_std(socket.into())
}

fn apply_socket_opts_internal(s: SockRef) -> io::Result<()> {
    s.set_keepalive(true)
}

#[cfg(unix)]
fn apply_socket_opts<S: AsRawFd>(socket: &S) -> io::Result<()> {
    let sock_ref = SockRef::from(socket);
    apply_socket_opts_internal(sock_ref)
}
#[cfg(windows)]
fn apply_socket_opts<S: AsRawSocket>(socket: &S) -> io::Result<()> {
    let sock_ref = SockRef::from(socket);
    apply_socket_opts_internal(sock_ref)
}

// A single TCP dial.
pub(crate) async fn tcp_dial_task(dial_addr: SocketAddr) -> io::Result<(AnyStream, SocketAddr)> {
    let dial_start = Instant::now();
    let socket = match dial_addr {
        SocketAddr::V4(..) => TcpSocket::new_v4()?,
        SocketAddr::V6(..) => TcpSocket::new_v6()?,
    };

    bind_socket(&socket, &dial_addr).await?;

    #[cfg(any(target_os = "android", target_os = "ios"))]
    if dial_addr.ip().is_loopback() {
        trace!(
            "[LEAF-PERF][PROXY][TCP] skip protect for loopback dial {}",
            &dial_addr
        );
    } else {
        protect_socket(socket.as_raw_fd()).await?;
    }

    trace!("[LEAF-PERF][PROXY][TCP] dial begin {}", &dial_addr);
    let stream = timeout(
        Duration::from_secs(*option::OUTBOUND_DIAL_TIMEOUT),
        socket.connect(dial_addr),
    )
    .await
    .map_err(|e| {
        trace!(
            "[LEAF-PERF][PROXY][TCP] dial timeout {} in {}ms: {}",
            &dial_addr,
            dial_start.elapsed().as_millis(),
            e
        );
        e
    })?
    .map_err(|e| {
        trace!(
            "[LEAF-PERF][PROXY][TCP] dial failed {} in {}ms: {}",
            &dial_addr,
            dial_start.elapsed().as_millis(),
            e
        );
        e
    })?;

    apply_socket_opts(&stream)?;

    trace!(
        "[LEAF-PERF][PROXY][TCP] dial connected {} <-> {} in {}ms",
        stream.local_addr()?,
        &dial_addr,
        dial_start.elapsed().as_millis()
    );
    Ok((Box::new(stream), dial_addr))
}

pub async fn connect_tcp_outbound(
    sess: &Session,
    dns_client: SyncDnsClient,
    handler: &AnyOutboundHandler,
) -> io::Result<Option<AnyStream>> {
    trace!(
        "[LEAF-PERF][PROXY][TCP] connect outbound handler={} destination={}",
        handler.tag(),
        sess.destination
    );
    match TcpOutboundHandler::connect_addr(handler.as_ref()) {
        Some(OutboundConnect::Proxy(addr, port)) => {
            trace!("[LEAF-PERF][PROXY][TCP] proxy connect {}:{}", addr, port);
            Ok(Some(new_tcp_stream(dns_client, &addr, &port).await?))
        }
        Some(OutboundConnect::Direct) => {
            trace!(
                "[LEAF-PERF][PROXY][TCP] direct connect {}",
                sess.destination
            );
            Ok(Some(
                new_direct_tcp_stream(
                    dns_client,
                    &sess.destination.host(),
                    &sess.destination.port(),
                )
                .await?,
            ))
        }
        Some(OutboundConnect::NoConnect) | None => Ok(None),
    }
}

pub async fn connect_udp_outbound(
    sess: &Session,
    dns_client: SyncDnsClient,
    handler: &AnyOutboundHandler,
) -> io::Result<Option<AnyOutboundTransport>> {
    trace!(
        "[LEAF-PERF][PROXY][UDP] connect outbound handler={} destination={}",
        handler.tag(),
        sess.destination
    );
    match UdpOutboundHandler::connect_addr(handler.as_ref()) {
        Some(OutboundConnect::Proxy(addr, port)) => {
            match UdpOutboundHandler::transport_type(handler.as_ref()) {
                DatagramTransportType::Datagram => {
                    let bind_indicator = udp_bind_indicator(&sess.source, Some(&addr));
                    trace!(
                        "[LEAF-PERF][PROXY][UDP] proxy datagram socket source={} bind={} proxy={}:{}",
                        sess.source, bind_indicator, addr, port
                    );
                    let socket = new_udp_socket_with_proxy(&bind_indicator, Some(&addr)).await?;
                    Ok(Some(OutboundTransport::Datagram(Box::new(
                        SimpleOutboundDatagram::new(socket, None, dns_client.clone(), false),
                    ))))
                }
                DatagramTransportType::Stream => {
                    trace!(
                        "[LEAF-PERF][PROXY][UDP] proxy stream connect {}:{}",
                        addr, port
                    );
                    let stream = new_tcp_stream(dns_client.clone(), &addr, &port).await?;
                    Ok(Some(OutboundTransport::Stream(stream)))
                }
                DatagramTransportType::Undefined => Ok(None),
            }
        }
        Some(OutboundConnect::Direct) => {
            trace!(
                "[LEAF-PERF][PROXY][UDP] direct socket source={}",
                sess.source
            );
            let socket = new_udp_socket(&sess.source).await?;
            let dest = match &sess.destination {
                SocksAddr::Domain(domain, port) => {
                    Some(SocksAddr::Domain(domain.to_owned(), port.to_owned()))
                }
                _ => None,
            };
            Ok(Some(OutboundTransport::Datagram(Box::new(
                SimpleOutboundDatagram::new(socket, dest, dns_client.clone(), true),
            ))))
        }
        Some(OutboundConnect::NoConnect) | None => Ok(None),
    }
}

// Dials a TCP stream.
pub async fn new_tcp_stream(
    dns_client: SyncDnsClient,
    address: &String,
    port: &u16,
) -> io::Result<AnyStream> {
    new_tcp_stream_with_fake_dns(dns_client, address, port, true).await
}

pub async fn new_direct_tcp_stream(
    dns_client: SyncDnsClient,
    address: &String,
    port: &u16,
) -> io::Result<AnyStream> {
    new_tcp_stream_with_fake_dns(dns_client, address, port, false).await
}

async fn new_tcp_stream_with_fake_dns(
    dns_client: SyncDnsClient,
    address: &String,
    port: &u16,
    allow_fake_dns: bool,
) -> io::Result<AnyStream> {
    let resolve_start = Instant::now();
    trace!("[LEAF-PERF][PROXY][TCP] resolve begin {}:{}", address, port);
    let mut resolver = if allow_fake_dns || address.parse::<IpAddr>().is_ok() {
        Resolver::new(dns_client.clone(), address, port)
            .map_err(|e| {
                trace!(
                    "[LEAF-PERF][PROXY][TCP] resolve failed {}:{} in {}ms: {}",
                    address,
                    port,
                    resolve_start.elapsed().as_millis(),
                    e
                );
                io::Error::new(
                    io::ErrorKind::Other,
                    format!("resolve address failed: {}", e),
                )
            })
            .await?
    } else {
        let mut ips = {
            dns_client
                .read()
                .await
                .lookup_real(address)
                .map_err(|e| {
                    trace!(
                        "[LEAF-PERF][PROXY][TCP] direct resolve failed {}:{} in {}ms: {}",
                        address,
                        port,
                        resolve_start.elapsed().as_millis(),
                        e
                    );
                    io::Error::new(
                        io::ErrorKind::Other,
                        format!("resolve address failed: {}", e),
                    )
                })
                .await?
        };
        let original_len = ips.len();
        ips.retain(|ip| !is_fake_dns_ip(ip));
        if ips.len() != original_len {
            trace!(
                "[LEAF-PERF][PROXY][TCP] direct resolve dropped fake DNS IPs {}:{} remaining={:?}",
                address, port, ips
            );
        }
        if ips.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("direct resolve returned only fake DNS IPs for {}", address),
            ));
        }
        ips.reverse();
        Resolver::from_ips(ips, *port)
    };
    trace!(
        "[LEAF-PERF][PROXY][TCP] resolve ready {}:{} in {}ms",
        address,
        port,
        resolve_start.elapsed().as_millis()
    );

    let mut last_err = None;

    let mut done = false;

    while !done {
        let mut tasks = Vec::new();
        for _ in 0..*option::OUTBOUND_DIAL_CONCURRENCY {
            let dial_addr = match resolver.next() {
                Some(a) => a,
                None => {
                    done = true; // run out
                    break; // break and execute tasks if there're any
                }
            };
            let t = tcp_dial_task(dial_addr);
            tasks.push(Box::pin(t));
        }
        if !tasks.is_empty() {
            match select_ok(tasks.into_iter()).await {
                Ok(v) => {
                    trace!(
                        "[LEAF-PERF][PROXY][TCP] connect selected {}:{} in {}ms",
                        address,
                        port,
                        resolve_start.elapsed().as_millis()
                    );
                    #[rustfmt::skip]
                    dns_client.read().await.optimize_cache(address.to_owned(), v.0.1.ip()).await;
                    #[rustfmt::skip]
                    return Ok(v.0.0);
                }
                Err(e) => {
                    trace!(
                        "[LEAF-PERF][PROXY][TCP] connect batch failed {}:{} in {}ms: {}",
                        address,
                        port,
                        resolve_start.elapsed().as_millis(),
                        e
                    );
                    last_err = Some(io::Error::new(
                        io::ErrorKind::Other,
                        format!("all attempts failed, last error: {}", e),
                    ));
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not resolve to any address",
        )
    }))
}

/// An interface with the ability to dial TCP connections.
#[async_trait]
pub trait TcpConnector: Send + Sync + Unpin {
    /// Dials a TCP connection.
    async fn new_tcp_stream(
        &self,
        dns_client: SyncDnsClient,
        address: &String,
        port: &u16,
    ) -> io::Result<AnyStream> {
        new_tcp_stream(dns_client, address, port).await
    }
}

/// An interface with the ability to create UDP sockets.
#[async_trait]
pub trait UdpConnector: Send + Sync + Unpin {
    /// Creates a UDP socket.
    async fn new_udp_socket(&self, indicator: &SocketAddr) -> io::Result<UdpSocket> {
        new_udp_socket(indicator).await
    }
}

/// A reliable transport for both inbound and outbound handlers.
pub trait ProxyStream: AsyncRead + AsyncWrite + Send + Sync + Unpin {}

impl<S> ProxyStream for S where S: AsyncRead + AsyncWrite + Send + Sync + Unpin {}

pub type AnyStream = Box<dyn ProxyStream>;

/// An outbound handler for both UDP and TCP outgoing connections.
pub trait OutboundHandler:
    TcpOutboundHandler + UdpOutboundHandler + Tag + Color + Send + Unpin
{
}

pub type AnyOutboundHandler = Arc<
    dyn OutboundHandler<Stream = AnyStream, UStream = AnyStream, Datagram = AnyOutboundDatagram>,
>;

#[derive(Debug, Clone)]
pub enum OutboundConnect {
    Proxy(String, u16),
    Direct,
    NoConnect,
}

/// An outbound handler for outgoing TCP conections.
#[async_trait]
pub trait TcpOutboundHandler: Send + Sync + Unpin {
    type Stream;

    /// Returns the address which the underlying transport should
    /// communicate with.
    fn connect_addr(&self) -> Option<OutboundConnect>;

    /// Handles a session with the given stream. On success, returns a
    /// stream wraps the incoming stream.
    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        stream: Option<Self::Stream>,
    ) -> io::Result<Self::Stream>;
}

type AnyTcpOutboundHandler = Box<dyn TcpOutboundHandler<Stream = AnyStream>>;

/// An unreliable transport for outbound handlers.
pub trait OutboundDatagram: Send + Unpin {
    /// Splits the datagram.
    fn split(
        self: Box<Self>,
    ) -> (
        Box<dyn OutboundDatagramRecvHalf>,
        Box<dyn OutboundDatagramSendHalf>,
    );
}

pub type AnyOutboundDatagram = Box<dyn OutboundDatagram>;

/// The receive half.
#[async_trait]
pub trait OutboundDatagramRecvHalf: Sync + Send + Unpin {
    /// Receives a message on the socket. On success, returns the number of
    /// bytes read and the origin of the message.
    async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocksAddr)>;
}

/// The send half.
#[async_trait]
pub trait OutboundDatagramSendHalf: Sync + Send + Unpin {
    /// Sends a message on the socket to `dst_addr`. On success, returns the
    /// number of bytes sent.
    ///
    /// `dst_addr` is not the proxy server address.
    async fn send_to(&mut self, buf: &[u8], dst_addr: &SocksAddr) -> io::Result<usize>;
}

/// An outbound handler for outgoing UDP connections.
#[async_trait]
pub trait UdpOutboundHandler: Send + Sync + Unpin {
    type UStream;
    type Datagram;

    /// Returns the address which the underlying transport should
    /// communicate with.
    fn connect_addr(&self) -> Option<OutboundConnect>;

    /// Returns the transport type of this handler.
    ///
    /// For example, for a SOCKS5 handler, the UDP transport type is
    /// `DatagramTransportType::Datagram`, but for a trojan handler, the transport
    /// type is `DatagramTransportType::Stream` because trojan transport UDP
    /// packets over TCP connections.
    fn transport_type(&self) -> DatagramTransportType;

    /// Handles a session with the transport. On success, returns an outbound
    /// datagram wraps the incoming transport.
    async fn handle<'a>(
        &'a self,
        sess: &'a Session,
        transport: Option<OutboundTransport<Self::UStream, Self::Datagram>>,
    ) -> io::Result<Self::Datagram>;
}

type AnyUdpOutboundHandler =
    Box<dyn UdpOutboundHandler<UStream = AnyStream, Datagram = AnyOutboundDatagram>>;

/// An outbound transport represents either a reliable or unreliable transport.
pub enum OutboundTransport<S, D> {
    /// The reliable transport.
    Stream(S),
    /// The unreliable transport.
    Datagram(D),
}

pub type AnyOutboundTransport = OutboundTransport<AnyStream, AnyOutboundDatagram>;

pub trait InboundHandler:
    TcpInboundHandler + UdpInboundHandler + Tag + Send + Sync + Unpin
{
    fn has_tcp(&self) -> bool;
    fn has_udp(&self) -> bool;
}

pub type AnyInboundHandler = Arc<
    dyn InboundHandler<
        TStream = AnyStream,
        TDatagram = AnyInboundDatagram,
        UStream = AnyStream,
        UDatagram = AnyInboundDatagram,
    >,
>;

/// An inbound handler for incoming TCP connections.
#[async_trait]
pub trait TcpInboundHandler: Send + Sync + Unpin {
    type TStream;
    type TDatagram;

    async fn handle<'a>(
        &'a self,
        sess: Session,
        stream: Self::TStream,
    ) -> std::io::Result<InboundTransport<Self::TStream, Self::TDatagram>>;
}

pub type AnyTcpInboundHandler =
    Arc<dyn TcpInboundHandler<TStream = AnyStream, TDatagram = AnyInboundDatagram>>;

/// An inbound handler for incoming UDP connections.
#[async_trait]
pub trait UdpInboundHandler: Send + Sync + Unpin {
    type UStream;
    type UDatagram;

    async fn handle<'a>(
        &'a self,
        socket: Self::UDatagram,
    ) -> io::Result<InboundTransport<Self::UStream, Self::UDatagram>>;
}

pub type AnyUdpInboundHandler =
    Arc<dyn UdpInboundHandler<UStream = AnyStream, UDatagram = AnyInboundDatagram>>;

/// An unreliable transport for inbound handlers.
pub trait InboundDatagram: Send + Sync + Unpin {
    /// Splits the datagram.
    fn split(
        self: Box<Self>,
    ) -> (
        Box<dyn InboundDatagramRecvHalf>,
        Box<dyn InboundDatagramSendHalf>,
    );

    /// Turns the datagram into a [`std::net::UdpSocket`].
    fn into_std(self: Box<Self>) -> io::Result<std::net::UdpSocket>;
}

pub type AnyInboundDatagram = Box<dyn InboundDatagram>;

/// The receive half.
#[async_trait]
pub trait InboundDatagramRecvHalf: Sync + Send + Unpin {
    /// Receives a single datagram message on the socket. On success, returns
    /// the number of bytes read, the source where this message
    /// originated and the destination this message shall be sent to.
    ///
    /// This should be implemented by a proxy inbound handler, the destination
    /// address could be decoded from the raw message according to the protocol
    /// specification.
    async fn recv_from(
        &mut self,
        buf: &mut [u8],
    ) -> ProxyResult<(usize, DatagramSource, SocksAddr)>;
}

/// The send half.
#[async_trait]
pub trait InboundDatagramSendHalf: Sync + Send + Unpin {
    /// Sends a datagram message on the socket to `dst_addr`, the `src_addr`
    /// specifies the origin of the message. On success, returns the number
    /// of bytes sent.
    ///
    /// This should be implemented by a proxy inbound handler, and the
    /// `src_addr` should be encapsulated into the protocol header to indicate
    /// the origin of the message.
    async fn send_to(
        &mut self,
        buf: &[u8],
        src_addr: &SocksAddr,
        dst_addr: &SocketAddr,
    ) -> io::Result<usize>;
}

pub enum BaseInboundTransport<S, D> {
    /// The reliable transport.
    Stream(S, Session),
    /// The unreliable transport.
    Datagram(D, Option<Session>),
    /// None.
    Empty,
}

pub type AnyBaseInboundTransport = BaseInboundTransport<AnyStream, AnyInboundDatagram>;

pub type IncomingTransport<S, D> =
    Box<dyn Stream<Item = BaseInboundTransport<S, D>> + Send + Unpin>;

pub type AnyIncomingTransport = IncomingTransport<AnyStream, AnyInboundDatagram>;

/// An inbound transport represents either a reliable or unreliable transport.
pub enum InboundTransport<S, D> {
    /// The reliable transport.
    Stream(S, Session),
    /// The unreliable transport.
    Datagram(D, Option<Session>),
    Incoming(IncomingTransport<S, D>),
    /// None.
    Empty,
}

pub type AnyInboundTransport = InboundTransport<AnyStream, AnyInboundDatagram>;
