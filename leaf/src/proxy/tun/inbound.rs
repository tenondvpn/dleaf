use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use futures::{sink::SinkExt, stream::StreamExt};
#[cfg(windows)]
use lazy_static::lazy_static;
use log::*;
use protobuf::Message;
#[cfg(windows)]
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc::channel as tokio_channel;
use tokio::sync::mpsc::{Receiver as TokioReceiver, Sender as TokioSender};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tun;
use tun::AbstractDevice;

use crate::{
    app::dispatcher::Dispatcher,
    app::fake_dns::{FakeDns, FakeDnsMode},
    app::nat_manager::NatManager,
    app::nat_manager::UdpPacket,
    config::{Inbound, TunInboundSettings},
    option,
    session::{DatagramSource, Network, Session, SocksAddr},
    Runner,
};

fn is_unproxyable_tun_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast()
                || ip == Ipv4Addr::new(224, 0, 0, 252)
                || ip == Ipv4Addr::new(239, 255, 255, 250)
        }
        IpAddr::V6(ip) => ip.is_unspecified() || ip.is_multicast(),
    }
}

fn is_unproxyable_tun_destination(destination: &SocksAddr) -> bool {
    match destination {
        SocksAddr::Ip(addr) => is_unproxyable_tun_ip(addr.ip()),
        SocksAddr::Domain(domain, _) => domain.is_empty(),
    }
}

use super::netstack;

#[cfg(windows)]
lazy_static! {
    static ref PREWARMED_WINDOWS_TUN: std::sync::Mutex<Option<tun::AsyncDevice>> =
        std::sync::Mutex::new(None);
}

#[cfg(windows)]
static WINDOWS_TUN_RUNTIME_ACTIVE: AtomicBool = AtomicBool::new(false);

#[cfg(windows)]
struct WindowsTunRuntimeGuard;

#[cfg(windows)]
impl Drop for WindowsTunRuntimeGuard {
    fn drop(&mut self) {
        WINDOWS_TUN_RUNTIME_ACTIVE.store(false, Ordering::SeqCst);
    }
}

fn configure_auto_tun(cfg: &mut tun::Configuration, include_destination: bool) {
    cfg.name(&*option::DEFAULT_TUN_NAME)
        .address(&*option::DEFAULT_TUN_IPV4_ADDR)
        .mtu(1500);

    #[cfg(not(windows))]
    if include_destination {
        cfg.destination(&*option::DEFAULT_TUN_IPV4_GW);
    }

    #[cfg(windows)]
    {
        use std::net::IpAddr;
        cfg.metric(1);
        let dns_servers: Vec<IpAddr> = option::DEFAULT_TUN_DNS
            .split(',')
            .filter_map(|s| s.trim().parse::<IpAddr>().ok())
            .collect();
        cfg.platform_config(move |platform| {
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    platform.wintun_file(dir.join("wintun.dll").into_os_string());
                }
            }
            if !dns_servers.is_empty() {
                platform.dns_servers(&dns_servers);
            }
        });
    }

    #[cfg(not(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mipsel",
        target_arch = "mipsel64",
    )))]
    {
        cfg.netmask(&*option::DEFAULT_TUN_IPV4_MASK);
    }

    cfg.up();
}

#[cfg(windows)]
pub fn prewarm_windows_tun() -> Result<()> {
    if WINDOWS_TUN_RUNTIME_ACTIVE.load(Ordering::SeqCst) {
        info!("skip Windows TUN prewarm: runtime TUN is active");
        return Ok(());
    }

    let mut slot = PREWARMED_WINDOWS_TUN
        .lock()
        .map_err(|_| anyhow!("prewarmed Windows TUN mutex poisoned"))?;
    if WINDOWS_TUN_RUNTIME_ACTIVE.load(Ordering::SeqCst) {
        info!("skip Windows TUN prewarm: runtime TUN became active");
        return Ok(());
    }
    if slot.is_some() {
        return Ok(());
    }

    let mut cfg = tun::Configuration::default();
    configure_auto_tun(&mut cfg, false);

    let tun = tun::create_as_async(&cfg).map_err(|e| anyhow!("prewarm tun failed: {}", e))?;
    let index = tun
        .tun_index()
        .map_err(|e| anyhow!("get prewarmed tun index failed: {}", e))?;
    std::env::set_var("LEAF_TUN_INTERFACE_INDEX", index.to_string());
    info!(
        "prewarmed Windows TUN adapter: name={}, index={}",
        tun.tun_name().unwrap_or_default(),
        index
    );

    *slot = Some(tun);
    Ok(())
}

#[cfg(windows)]
pub fn release_prewarmed_windows_tun() {
    if let Ok(mut slot) = PREWARMED_WINDOWS_TUN.lock() {
        if slot.take().is_some() {
            info!("released prewarmed Windows TUN adapter");
        }
    }
}

#[cfg(windows)]
fn take_prewarmed_windows_tun(cfg: &tun::Configuration) -> Result<Option<tun::AsyncDevice>> {
    WINDOWS_TUN_RUNTIME_ACTIVE.store(true, Ordering::SeqCst);

    let Some(mut tun) = PREWARMED_WINDOWS_TUN
        .lock()
        .map_err(|_| anyhow!("prewarmed Windows TUN mutex poisoned"))?
        .take()
    else {
        return Ok(None);
    };

    tun.configure(cfg)
        .map_err(|e| anyhow!("configure prewarmed tun failed: {}", e))?;
    info!(
        "using prewarmed Windows TUN adapter: name={}",
        tun.tun_name().unwrap_or_default()
    );
    Ok(Some(tun))
}

#[cfg(windows)]
fn mark_windows_tun_runtime_active() -> WindowsTunRuntimeGuard {
    WINDOWS_TUN_RUNTIME_ACTIVE.store(true, Ordering::SeqCst);
    WindowsTunRuntimeGuard
}

fn ipv4_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// If `pkt` is an IPv4 UDP packet destined to port 443 (QUIC), build an RFC 792
/// ICMP Destination Unreachable / Port Unreachable (Type 3, Code 3) reply so
/// the OS immediately returns ECONNREFUSED and apps (e.g. Facebook mvfst)
/// fall back to TCP 443 in <1ms instead of waiting seconds for QUIC timeout.
fn build_icmp_port_unreachable_v4(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    if pkt[9] != 17 {
        // Not UDP
        return None;
    }
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
    if dst_port != 443 {
        return None;
    }
    let quoted_len = ihl + 8;
    let total_len = 20 + 8 + quoted_len;
    let mut out = vec![0u8; total_len];

    // IPv4 header (20 bytes): swap src and dst IP, protocol = 1 (ICMP)
    out[0] = 0x45;
    out[1] = 0x00;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[4..6].copy_from_slice(&0u16.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[8] = 64; // TTL
    out[9] = 1; // ICMP
    out[12..16].copy_from_slice(&pkt[16..20]); // src = original dst
    out[16..20].copy_from_slice(&pkt[12..16]); // dst = original src
    let ip_cksum = ipv4_checksum(&out[0..20]);
    out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // ICMP header (8 bytes): Type=3 (Dest Unreachable), Code=3 (Port Unreachable)
    out[20] = 3;
    out[21] = 3;
    out[28..total_len].copy_from_slice(&pkt[0..quoted_len]);
    let icmp_cksum = ipv4_checksum(&out[20..total_len]);
    out[22..24].copy_from_slice(&icmp_cksum.to_be_bytes());
    Some(out)
}

async fn handle_inbound_stream(
    stream: netstack::TcpStream,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    inbound_tag: String,
    dispatcher: Arc<Dispatcher>,
    fakedns: Arc<FakeDns>,
) {
    let flow_start = Instant::now();
    let mut sess = Session {
        network: Network::Tcp,
        source: local_addr,
        local_addr: remote_addr.clone(),
        destination: SocksAddr::Ip(remote_addr.clone()),
        inbound_tag: inbound_tag,
        ..Default::default()
    };
    // Whether to override the destination according to Fake DNS.
    log::trace!(
        "[TUN][TCP] accepted {} -> {}",
        local_addr,
        remote_addr
    );
    if is_unproxyable_tun_ip(remote_addr.ip()) {
        log::trace!(
            "[TUN][TCP] drop unproxyable {} -> {}",
            local_addr,
            remote_addr
        );
        return;
    }
    if fakedns.is_fake_ip(&remote_addr.ip()).await {
        if let Some(domain) = fakedns.query_domain(&remote_addr.ip()).await {
            if domain.is_empty() {
                log::trace!(
                    "[TUN][TCP] drop empty fake dns domain {} -> {}",
                    local_addr,
                    remote_addr
                );
                return;
            }
            log::trace!(
                "[TUN][TCP] fake dns {} -> {} in {}ms",
                remote_addr.ip(),
                domain,
                flow_start.elapsed().as_millis()
            );
            sess.destination = SocksAddr::Domain(domain, remote_addr.port());
        } else {
            // Although requests targeting fake IPs are assumed
            // never happen in real network traffic, which are
            // likely caused by poisoned DNS cache records, we
            // still have a chance to sniff the request domain
            // for TLS traffic in dispatcher.
            if remote_addr.port() != 443 {
                log::trace!(
                    "[TUN][TCP] reject fake ip without domain {}",
                    &remote_addr.ip()
                );
                return;
            }
        }
    }
    log::trace!(
        "[TUN][TCP] dispatch begin {} -> {} after {}ms",
        local_addr,
        sess.destination,
        flow_start.elapsed().as_millis()
    );
    dispatcher.dispatch_tcp(sess, stream).await;
    log::trace!(
        "[TUN][TCP] dispatch end {} -> {} total={}ms",
        local_addr,
        remote_addr,
        flow_start.elapsed().as_millis()
    );
}

async fn handle_inbound_datagram(
    socket: Box<netstack::UdpSocket>,
    inbound_tag: String,
    nat_manager: Arc<NatManager>,
    fakedns: Arc<FakeDns>,
) {
    // The socket to receive/send packets from/to the netstack.
    let (ls, mut lr) = socket.split();
    let ls = Arc::new(ls);

    // The channel for sending back datagrams from NAT manager to netstack.
    let (l_tx, mut l_rx): (TokioSender<UdpPacket>, TokioReceiver<UdpPacket>) = tokio_channel(32);

    // Receive datagrams from NAT manager and send back to netstack.
    let fakedns_cloned = fakedns.clone();
    let ls_cloned = ls.clone();
    tokio::spawn(async move {
        let mut downlink_count: u64 = 0;
        let mut downlink_bytes: u64 = 0;
        let mut last_report = Instant::now();
        while let Some(pkt) = l_rx.recv().await {
            downlink_count += 1;
            downlink_bytes += pkt.data.len() as u64;
            option::tun_stats::UDP_DOWN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let src_addr = match pkt.src_addr {
                SocksAddr::Ip(a) => a,
                SocksAddr::Domain(domain, port) => {
                    if let Some(ip) = fakedns_cloned.query_fake_ip(&domain).await {
                        SocketAddr::new(ip, port)
                    } else {
                        warn!(
                            "Received datagram with source address {}:{} without paired fake IP found.",
                            &domain, &port
                        );
                        continue;
                    }
                }
            };
            let dst_addr_for_log = pkt.dst_addr.clone();
            if let Err(e) = ls_cloned.send_to(&pkt.data[..], &src_addr, &pkt.dst_addr.must_ip()) {
                warn!(
                    "[LEAF-PERF][TUN][UDP] send downlink to netstack failed: {}",
                    e
                );
            }
            if last_report.elapsed() >= Duration::from_secs(2) {
                trace!(
                    "[TUN][UDP] downlink packets={} bytes={} last_src={} last_dst={}",
                    downlink_count, downlink_bytes, src_addr, dst_addr_for_log
                );
                downlink_count = 0;
                downlink_bytes = 0;
                last_report = Instant::now();
            }
        }
    });

    // Accept datagrams from netstack and send to NAT manager.
    let mut uplink_count: u64 = 0;
    let mut uplink_bytes: u64 = 0;
    let mut last_uplink_report = Instant::now();
    loop {
        match lr.recv_from().await {
            Err(e) => {
                log::warn!("[LEAF-PERF][TUN][UDP] recv from netstack failed: {}", e);
            }
            Ok((data, src_addr, dst_addr)) => {
                uplink_count += 1;
                uplink_bytes += data.len() as u64;
                option::tun_stats::UDP_UP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if last_uplink_report.elapsed() >= Duration::from_secs(2) {
                    trace!(
                        "[TUN][UDP] uplink packets={} bytes={} last_src={} last_dst={}",
                        uplink_count, uplink_bytes, src_addr, dst_addr
                    );
                    uplink_count = 0;
                    uplink_bytes = 0;
                    last_uplink_report = Instant::now();
                }
                // Fake DNS logic.
                if dst_addr.port() == 53 {
                    option::tun_stats::DNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let dns_start = Instant::now();
                    log::trace!(
                        "[TUN][UDP][DNS] fake dns packet {} -> {}",
                        src_addr,
                        dst_addr
                    );
                    let fake = fakedns.generate_fake_response(&data).await;
                    option::tun_stats::DNS_MAX_MS.fetch_max(
                        dns_start.elapsed().as_millis() as u64,
                        std::sync::atomic::Ordering::Relaxed,
                    );
                    match fake {
                        Ok(resp) => {
                            option::tun_stats::DNS_FAKE
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if let Err(e) = ls.send_to(resp.as_ref(), &dst_addr, &src_addr) {
                                warn!(
                                    "[TUN][UDP][DNS] send fake response failed: {}",
                                    e
                                );
                            }
                            trace!(
                                "[TUN][UDP][DNS] fake response done {} -> {} in {}ms",
                                src_addr,
                                dst_addr,
                                dns_start.elapsed().as_millis()
                            );
                            continue;
                        }
                        Err(err) => {
                            option::tun_stats::DNS_ERR
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            trace!("generate fake ip failed: {}", err);
                        }
                    }
                }

                // DROP_QUIC：丢弃发往 UDP 443 的数据报（QUIC），逼应用回落到 TCP（见 option::drop_quic）。
                if dst_addr.port() == 443 && option::drop_quic() {
                    option::tun_stats::UDP_DROP443
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    continue;
                }

                // Whether to override the destination according to Fake DNS.
                //
                // WARNING
                //
                // This allows datagram to have a domain name as destination,
                // but real UDP traffic are sent with IP address only. If the
                // outbound for this datagram is a direct one, the outbound
                // would resolve the domain to IP address before sending out
                // the datagram. If the outbound is a proxy one, it would
                // require a proxy server with the ability to handle datagrams
                // with domain name destination, leaf itself of course supports
                // this feature very well.
                if is_unproxyable_tun_ip(dst_addr.ip()) {
                    log::trace!(
                        "[TUN][UDP] drop unproxyable {} -> {}",
                        src_addr,
                        dst_addr
                    );
                    continue;
                }

                let dst_addr = if fakedns.is_fake_ip(&dst_addr.ip()).await {
                    if let Some(domain) = fakedns.query_domain(&dst_addr.ip()).await {
                        trace!(
                            "[TUN][UDP] fake dns {} -> {}",
                            dst_addr.ip(),
                            domain
                        );
                        SocksAddr::Domain(domain, dst_addr.port())
                    } else {
                        log::trace!(
                            "[TUN][UDP] reject fake ip without domain {}",
                            &dst_addr.ip()
                        );
                        continue;
                    }
                } else {
                    SocksAddr::Ip(dst_addr)
                };

                if is_unproxyable_tun_destination(&dst_addr) {
                    log::trace!(
                        "[TUN][UDP] drop unproxyable destination {} -> {}",
                        src_addr,
                        dst_addr
                    );
                    continue;
                }

                let dgram_src = DatagramSource::new(src_addr, None);
                let pkt = UdpPacket::new(data, SocksAddr::Ip(src_addr), dst_addr);
                nat_manager
                    .send(None, &dgram_src, &inbound_tag, &l_tx, pkt)
                    .await;
            }
        }
    }
}

pub fn new(
    inbound: Inbound,
    dispatcher: Arc<Dispatcher>,
    nat_manager: Arc<NatManager>,
) -> Result<Runner> {
    let settings = TunInboundSettings::parse_from_bytes(&inbound.settings)?;
    let can_use_prewarmed_windows_tun = settings.fd < 0 && settings.auto;
    trace!(
        "[LEAF-PERF][TUN] config fd={} auto={} mtu={} name={} address={} gateway={} netmask={}",
        settings.fd,
        settings.auto,
        settings.mtu,
        settings.name,
        settings.address,
        settings.gateway,
        settings.netmask
    );

    let mut cfg = tun::Configuration::default();
    if settings.fd >= 0 {
        cfg.raw_fd(settings.fd);
    } else if settings.auto {
        configure_auto_tun(&mut cfg, true);
    } else {
        cfg.name(settings.name)
            .address(settings.address)
            .destination(settings.gateway)
            .mtu(settings.mtu.try_into().unwrap_or(1500));

        #[cfg(not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "mipsel",
            target_arch = "mipsel64",
        )))]
        {
            cfg.netmask(settings.netmask);
        }

        cfg.up();
    }

    // FIXME it's a bad design to have 2 lists in config while we need only one
    let fake_dns_exclude = settings.fake_dns_exclude;
    let fake_dns_include = settings.fake_dns_include;
    if !fake_dns_exclude.is_empty() && !fake_dns_include.is_empty() {
        return Err(anyhow!(
            "fake DNS run in either include mode or exclude mode"
        ));
    }
    let (fake_dns_mode, fake_dns_filters) = if !fake_dns_include.is_empty() {
        (FakeDnsMode::Include, fake_dns_include)
    } else {
        (FakeDnsMode::Exclude, fake_dns_exclude)
    };

    #[cfg(windows)]
    let windows_tun_runtime_guard = if can_use_prewarmed_windows_tun {
        Some(mark_windows_tun_runtime_active())
    } else {
        None
    };
    #[cfg(windows)]
    let mut tun = if can_use_prewarmed_windows_tun {
        match take_prewarmed_windows_tun(&cfg)? {
            Some(tun) => tun,
            None => tun::create_as_async(&cfg).map_err(|e| anyhow!("create tun failed: {}", e))?,
        }
    } else {
        tun::create_as_async(&cfg).map_err(|e| anyhow!("create tun failed: {}", e))?
    };
    #[cfg(not(windows))]
    let tun = tun::create_as_async(&cfg).map_err(|e| anyhow!("create tun failed: {}", e))?;
    let (stack, tcp_listener, udp_socket) = netstack::NetStack::new();
    #[cfg(windows)]
    {
        let index = tun
            .tun_index()
            .map_err(|e| anyhow!("get tun index failed: {}", e))?;
        std::env::set_var("LEAF_TUN_INTERFACE_INDEX", index.to_string());
        info!(
            "created Windows TUN adapter: name={}, index={}",
            tun.tun_name().unwrap_or_default(),
            index
        );
    }

    if settings.auto {
        assert!(settings.fd == -1, "tun-auto is not compatible with tun-fd");
    }

    Ok(Box::pin(async move {
        #[cfg(windows)]
        let _windows_tun_runtime_guard = windows_tun_runtime_guard;

        let fakedns = Arc::new(FakeDns::new(fake_dns_mode));
        for filter in fake_dns_filters.into_iter() {
            fakedns.add_filter(filter).await;
        }

        let inbound_tag = inbound.tag.clone();
        let framed = tun.into_framed();
        let (mut tun_sink, mut tun_stream) = framed.split();
        let mut tcp_listener = tcp_listener;
        let (mut stack_sink, mut stack_stream) = stack.split();

        let mut futs: Vec<Runner> = Vec::new();

        // Reads packet from stack and sends to TUN.
        let (icmp_tx, mut icmp_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);

        futs.push(Box::pin(async move {
            let mut pkt_count: u64 = 0;
            let mut byte_count: u64 = 0;
            let mut last_report = Instant::now();
            let mut fails: u32 = 0;
            let mut end = String::from("stack->tun: stream ended (None)");
            let mut icmp_open = true;
            loop {
                let maybe_pkt: Option<Vec<u8>> = tokio::select! {
                    biased;
                    icmp = icmp_rx.recv(), if icmp_open => {
                        match icmp {
                            Some(p) => Some(p),
                            None => {
                                icmp_open = false;
                                continue;
                            }
                        }
                    }
                    item = stack_stream.next() => {
                        match item {
                            Some(Ok(p)) => Some(p),
                            Some(Err(_)) => continue,
                            None => break,
                        }
                    }
                };
                if let Some(pkt) = maybe_pkt {
                    pkt_count += 1;
                    byte_count += pkt.len() as u64;
                    let pkt_len = pkt.len();
                    option::tun_stats::PKT_OUT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    option::tun_stats::BYTES_OUT
                        .fetch_add(pkt_len as u64, std::sync::atomic::Ordering::Relaxed);
                    let send_at = Instant::now();
                    if let Err(e) = tun_sink.send(pkt).await {
                        fails += 1;
                        option::tun_stats::SEND_FAIL_TOTAL
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        warn!(
                            "[LEAF-PERF][TUN] stack->tun send failed ({} in a row) after {} bytes pkt: {}",
                            fails, pkt_len, e
                        );
                        if fails >= option::tun_stats::MAX_CONSECUTIVE_SEND_FAIL {
                            end = format!(
                                "stack->tun: {} consecutive send failures, last: {}",
                                fails, e
                            );
                            break;
                        }
                        continue;
                    }
                    fails = 0;
                    option::tun_stats::note_out_send(send_at.elapsed().as_millis() as u64);
                    if last_report.elapsed() >= Duration::from_secs(2) {
                        trace!(
                            "[TUN] stack->tun packets={} bytes={}",
                            pkt_count, byte_count
                        );
                        pkt_count = 0;
                        byte_count = 0;
                        last_report = Instant::now();
                    }
                }
            }
            option::tun_stats::set_exit_reason(end);
        }));

        // Reads packet from TUN and sends to stack.
        futs.push(Box::pin(async move {
            let mut pkt_count: u64 = 0;
            let mut byte_count: u64 = 0;
            let mut last_report = Instant::now();
            let mut fails: u32 = 0;
            let mut end = String::from("tun->stack: utun stream ended (None)");
            while let Some(pkt) = tun_stream.next().await {
                if let Ok(pkt) = pkt {
                    if option::drop_quic() {
                        if let Some(icmp_reply) = build_icmp_port_unreachable_v4(&pkt) {
                            option::tun_stats::UDP_DROP443
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let _ = icmp_tx.try_send(icmp_reply);
                            continue;
                        }
                    }
                    pkt_count += 1;
                    byte_count += pkt.len() as u64;
                    let pkt_len = pkt.len();
                    option::tun_stats::PKT_IN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    option::tun_stats::BYTES_IN
                        .fetch_add(pkt_len as u64, std::sync::atomic::Ordering::Relaxed);
                    let send_at = Instant::now();
                    if let Err(e) = stack_sink.send(pkt).await {
                        fails += 1;
                        option::tun_stats::SEND_FAIL_TOTAL
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        warn!(
                            "[LEAF-PERF][TUN] tun->stack send failed ({} in a row) after {} bytes pkt: {}",
                            fails, pkt_len, e
                        );
                        if fails >= option::tun_stats::MAX_CONSECUTIVE_SEND_FAIL {
                            end = format!(
                                "tun->stack: {} consecutive send failures, last: {}",
                                fails, e
                            );
                            break;
                        }
                        continue;
                    }
                    fails = 0;
                    option::tun_stats::note_in_send(send_at.elapsed().as_millis() as u64);
                    if last_report.elapsed() >= Duration::from_secs(2) {
                        trace!(
                            "[TUN] tun->stack packets={} bytes={}",
                            pkt_count, byte_count
                        );
                        pkt_count = 0;
                        byte_count = 0;
                        last_report = Instant::now();
                    }
                }
            }
            option::tun_stats::set_exit_reason(end);
        }));

        // Extracts TCP connections from stack and sends them to the dispatcher.
        let inbound_tag_cloned = inbound_tag.clone();
        let fakedns_cloned = fakedns.clone();
        let tcp_dispatcher = dispatcher.clone();
        futs.push(Box::pin(async move {
            let tcp_slots = Arc::new(Semaphore::new(*option::TUN_TCP_CONCURRENCY));
            while let Some((stream, local_addr, remote_addr)) = tcp_listener.next().await {
                trace!(
                    "[TUN][TCP] listener got {} -> {}",
                    local_addr, remote_addr
                );
                let permit = match tcp_slots.clone().try_acquire_owned() {
                    Ok(permit) => permit,
                    Err(_) => {
                        option::TUN_TCP_REJECTED
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        log::warn!(
                            "[LEAF-PERF][TUN][TCP] concurrency full, closing {} -> {}",
                            local_addr,
                            remote_addr
                        );
                        tokio::spawn(async move {
                            let mut stream = stream;
                            let _ = stream.shutdown().await;
                        });
                        continue;
                    }
                };
                let inbound_tag = inbound_tag_cloned.clone();
                let dispatcher = tcp_dispatcher.clone();
                let fakedns = fakedns_cloned.clone();
                option::tun_stats::TCP_ACCEPTED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                option::tun_stats::TCP_ACTIVE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_inbound_stream(
                        stream,
                        local_addr,
                        remote_addr,
                        inbound_tag,
                        dispatcher,
                        fakedns,
                    )
                    .await;
                    option::tun_stats::TCP_ACTIVE
                        .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
                });
            }
            option::tun_stats::set_exit_reason("tcp listener: stream ended (None)".to_string());
        }));

        // Receive and send UDP packets between netstack and NAT manager. The NAT
        // manager would maintain UDP sessions and send them to the dispatcher.
        futs.push(Box::pin(async move {
            handle_inbound_datagram(udp_socket, inbound_tag, nat_manager, fakedns.clone()).await;
            option::tun_stats::set_exit_reason("udp datagram handler: returned".to_string());
        }));

        trace!("[LEAF-PERF][TUN] start tun inbound");
        futures::future::select_all(futs).await;
    }))
}
