use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use futures::future::select_ok;
use log::*;
use lru::LruCache;
use rand::{rngs::StdRng, Rng, SeedableRng};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Mutex as TokioMutex;
use tokio::time::timeout;
use trust_dns_proto::{
    op::{
        header::MessageType, op_code::OpCode, query::Query, response_code::ResponseCode, Message,
    },
    rr::{record_data::RData, record_type::RecordType, Name},
};

use crate::{option, proxy::UdpConnector};

#[derive(Clone, Debug)]
pub struct CacheEntry {
    pub ips: Vec<IpAddr>,
    // The deadline this entry should be considered expired.
    pub deadline: Instant,
    /// Where the answer came from: "udp" (plain), "tunnel" (TCP DNS over the SOCKS inbound), "dot" or "static".
    /// Only used for the flow log.
    pub how: &'static str,
}

pub struct DnsClient {
    servers: Vec<SocketAddr>,
    hosts: HashMap<String, Vec<IpAddr>>,
    ipv4_cache: Arc<TokioMutex<LruCache<String, CacheEntry>>>,
    ipv6_cache: Arc<TokioMutex<LruCache<String, CacheEntry>>>,
}

impl DnsClient {
    fn is_fake_dns_ip(ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => {
                let octets = ip.octets();
                octets[0] == 198 && (octets[1] == 18 || octets[1] == 19)
            }
            IpAddr::V6(_) => false,
        }
    }

    fn load_servers(dns: &crate::config::Dns) -> Result<Vec<SocketAddr>> {
        Self::load_servers_with_port(dns, 53)
    }

    fn load_servers_with_port(dns: &crate::config::Dns, port: u16) -> Result<Vec<SocketAddr>> {
        let mut servers = Vec::new();
        for server in dns.servers.iter() {
            servers.push(SocketAddr::new(server.parse::<IpAddr>()?, port));
        }
        if servers.is_empty() {
            return Err(anyhow!("no dns servers"));
        }
        Ok(servers)
    }

    fn load_hosts(dns: &crate::config::Dns) -> HashMap<String, Vec<IpAddr>> {
        let mut hosts = HashMap::new();
        for (name, ips) in dns.hosts.iter() {
            hosts.insert(name.to_owned(), ips.values.to_vec());
        }
        let mut parsed_hosts = HashMap::new();
        for (name, static_ips) in hosts.iter() {
            let mut ips = Vec::new();
            for ip in static_ips {
                if let Ok(parsed_ip) = ip.parse::<IpAddr>() {
                    ips.push(parsed_ip);
                }
            }
            parsed_hosts.insert(name.to_owned(), ips);
        }
        parsed_hosts
    }

    pub fn new(dns: &protobuf::SingularPtrField<crate::config::Dns>) -> Result<Self> {
        Self::new_with_port(dns, 53)
    }

    /// Same as [`DnsClient::new`] but with a non-standard DNS port; only tests need it (production is port 53).
    pub fn new_with_port(
        dns: &protobuf::SingularPtrField<crate::config::Dns>,
        port: u16,
    ) -> Result<Self> {
        let dns = if let Some(dns) = dns.as_ref() {
            dns
        } else {
            return Err(anyhow!("empty dns config"));
        };
        let servers = Self::load_servers_with_port(dns, port)?;
        let hosts = Self::load_hosts(dns);
        let ipv4_cache = Arc::new(TokioMutex::new(LruCache::<String, CacheEntry>::new(
            *option::DNS_CACHE_SIZE,
        )));
        let ipv6_cache = Arc::new(TokioMutex::new(LruCache::<String, CacheEntry>::new(
            *option::DNS_CACHE_SIZE,
        )));

        Ok(DnsClient {
            servers,
            hosts,
            ipv4_cache,
            ipv6_cache,
        })
    }

    pub fn reload(&mut self, dns: &protobuf::SingularPtrField<crate::config::Dns>) -> Result<()> {
        let dns = if let Some(dns) = dns.as_ref() {
            dns
        } else {
            return Err(anyhow!("empty dns config"));
        };
        let servers = Self::load_servers(dns)?;
        let hosts = Self::load_hosts(dns);
        self.servers = servers;
        self.hosts = hosts;
        Ok(())
    }

    async fn optimize_cache_ipv4(&self, address: String, connected_ip: IpAddr) {
        // Nothing to do if the target address is an IP address.
        if address.parse::<IpAddr>().is_ok() {
            return;
        }

        // If the connected IP is not in the first place, we should optimize it.
        let mut new_entry = if let Some(entry) = self.ipv4_cache.lock().await.get(&address) {
            if !entry.ips.starts_with(&[connected_ip]) && entry.ips.contains(&connected_ip) {
                entry.clone()
            } else {
                return;
            }
        } else {
            return;
        };

        // Move failed IPs to the end, the optimized vector starts with the connected IP.
        if let Ok(idx) = new_entry.ips.binary_search(&connected_ip) {
            trace!("updates DNS cache item from\n{:#?}", &new_entry);
            new_entry.ips.rotate_left(idx);
            trace!("to\n{:#?}", &new_entry);
            self.ipv4_cache.lock().await.put(address, new_entry);
            trace!("updated cache");
        }
    }

    async fn optimize_cache_ipv6(&self, address: String, connected_ip: IpAddr) {
        // Nothing to do if the target address is an IP address.
        if address.parse::<IpAddr>().is_ok() {
            return;
        }

        // If the connected IP is not in the first place, we should optimize it.
        let mut new_entry = if let Some(entry) = self.ipv6_cache.lock().await.get(&address) {
            if !entry.ips.starts_with(&[connected_ip]) && entry.ips.contains(&connected_ip) {
                entry.clone()
            } else {
                return;
            }
        } else {
            return;
        };

        // Move failed IPs to the end, the optimized vector starts with the connected IP.
        if let Ok(idx) = new_entry.ips.binary_search(&connected_ip) {
            trace!("updates DNS cache item from\n{:#?}", &new_entry);
            new_entry.ips.rotate_left(idx);
            trace!("to\n{:#?}", &new_entry);
            self.ipv6_cache.lock().await.put(address, new_entry);
            trace!("updated cache");
        }
    }

    /// Updates the cache according to the IP address successfully connected.
    pub async fn optimize_cache(&self, address: String, connected_ip: IpAddr) {
        match connected_ip {
            IpAddr::V4(..) => self.optimize_cache_ipv4(address, connected_ip).await,
            IpAddr::V6(..) => self.optimize_cache_ipv6(address, connected_ip).await,
        }
    }

    /// Sends one DNS query as TCP DNS (RFC 1035 4.2.2: 2-byte length prefix) to `server` through
    /// leaf's own local SOCKS5 inbound at `socks`, and returns the raw response message.
    ///
    /// Why: a plain UDP query leaves the device on the local network, in the clear, and in censored
    /// networks the answer is often forged (resolving www.wikipedia.org returned Facebook/Twitter
    /// addresses).  Going through the SOCKS inbound makes it an ordinary session inside leaf, so the
    /// routing rules (`PORT-RANGE, 53-53, SS` first) send it through the proxy tunnel.  The
    /// destination is an IP address, so routing never needs to resolve a name again for it.
    pub async fn query_via_socks(
        socks: &SocketAddr,
        request: &[u8],
        server: &SocketAddr,
    ) -> Result<Vec<u8>> {
        let ip = match server.ip() {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => return Err(anyhow!("dns via socks: IPv6 server not supported")),
        };
        if request.len() > u16::MAX as usize {
            return Err(anyhow!("dns query too large for TCP framing"));
        }
        let mut stream = TcpStream::connect(socks).await?;
        stream.set_nodelay(true).ok();

        // SOCKS5, no authentication.
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greet = [0u8; 2];
        stream.read_exact(&mut greet).await?;
        if greet[0] != 0x05 || greet[1] != 0x00 {
            return Err(anyhow!("dns via socks: method rejected {:?}", greet));
        }
        // CONNECT to the DNS server, IPv4 address type.
        let mut req = Vec::with_capacity(10);
        req.extend_from_slice(&[0x05, 0x01, 0x00, 0x01]);
        req.extend_from_slice(&ip.octets());
        req.extend_from_slice(&server.port().to_be_bytes());
        stream.write_all(&req).await?;
        let mut rep = [0u8; 4];
        stream.read_exact(&mut rep).await?;
        if rep[0] != 0x05 || rep[1] != 0x00 {
            return Err(anyhow!("dns via socks: connect refused, reply {:?}", rep));
        }
        // Skip the bound address in the reply (length depends on the address type).
        let skip = match rep[3] {
            0x01 => 4 + 2,
            0x04 => 16 + 2,
            0x03 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).await?;
                l[0] as usize + 2
            }
            t => return Err(anyhow!("dns via socks: bad address type {}", t)),
        };
        let mut sink = vec![0u8; skip];
        stream.read_exact(&mut sink).await?;

        // TCP DNS: 2-byte length, then the message.
        let mut framed = Vec::with_capacity(request.len() + 2);
        framed.extend_from_slice(&(request.len() as u16).to_be_bytes());
        framed.extend_from_slice(request);
        stream.write_all(&framed).await?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let n = u16::from_be_bytes(len) as usize;
        if n < 12 {
            return Err(anyhow!("dns via socks: response too short ({} bytes)", n));
        }
        let mut resp = vec![0u8; n];
        stream.read_exact(&mut resp).await?;
        Ok(resp)
    }

    /// Parses one DNS response into a cache entry.  Shared by the UDP path and the SOCKS/TCP path.
    /// Every failure is an `Err` with the same text the UDP path always used.
    pub fn parse_response(
        buf: &[u8],
        host: &str,
        server: &SocketAddr,
        start: tokio::time::Instant,
    ) -> Result<CacheEntry> {
        let resp = match Message::from_vec(buf) {
            Ok(resp) => resp,
            Err(err) => return Err(anyhow!("parse message failed: {:?}", err)),
        };
        if resp.response_code() != ResponseCode::NoError {
            return Err(anyhow!("response error {}", resp.response_code()));
        }
        let mut ips = Vec::new();
        for ans in resp.answers() {
            // TODO checks?
            match ans.rdata() {
                RData::A(ip) => {
                    ips.push(IpAddr::V4(ip.to_owned()));
                }
                RData::AAAA(ip) => {
                    ips.push(IpAddr::V6(ip.to_owned()));
                }
                _ => (),
            }
        }
        if ips.is_empty() {
            // response with 0 records
            return Err(anyhow!("no records"));
        }
        let elapsed = tokio::time::Instant::now().duration_since(start);
        let ttl = resp.answers().iter().next().unwrap().ttl();
        debug!(
            "return {} ips (ttl {}) for {} from {} in {}ms",
            ips.len(),
            ttl,
            host,
            server,
            elapsed.as_millis(),
        );
        let deadline = match Instant::now().checked_add(Duration::from_secs(ttl.into())) {
            Some(d) => d,
            None => return Err(anyhow!("invalid ttl")),
        };
        let entry = CacheEntry { ips, deadline, how: "udp" };
        trace!("ips for {}:\n{:#?}", host, &entry);
        Ok(entry)
    }

    /// The same retry loop as the UDP path, but every attempt goes through [`query_via_socks`].
    async fn query_task_via_socks(
        &self,
        socks: &SocketAddr,
        request: Vec<u8>,
        host: &str,
        server: &SocketAddr,
    ) -> Result<CacheEntry> {
        let mut last_err = None;
        for _i in 0..*option::MAX_DNS_RETRIES {
            debug!("looking up host {} on {} via socks {}", host, server, socks);
            let start = tokio::time::Instant::now();
            match timeout(
                Duration::from_secs(*option::DNS_TIMEOUT),
                Self::query_via_socks(socks, &request, server),
            )
            .await
            {
                Ok(Ok(buf)) => match Self::parse_response(&buf, host, server, start) {
                    Ok(mut entry) => {
                        entry.how = "tunnel";
                        return Ok(entry);
                    }
                    Err(e) => {
                        // broken / error / empty response, no retry (same as the UDP path)
                        last_err = Some(e);
                        break;
                    }
                },
                Ok(Err(e)) => {
                    last_err = Some(anyhow!("dns via socks failed: {}", e));
                    // connect / handshake / io error, retry
                }
                Err(e) => {
                    last_err = Some(anyhow!("recv timeout: {}", e));
                    // timeout, retry
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("all lookup attempts failed")))
    }

    /// One DNS query over TLS (RFC 7858) straight to `server`:853, not through the tunnel.
    ///
    /// The certificate is NOT verified: most public resolvers have no IP SAN, and this is the same
    /// availability-style check the app's own DoT probe does.  An on-path box can therefore still
    /// block or MITM it, but plain-UDP forgery (the poisoning seen in practice) cannot happen.
    #[cfg(feature = "rustls-tls")]
    pub async fn query_dot(request: &[u8], server: &SocketAddr) -> Result<Vec<u8>> {
        Self::query_dot_on(request, SocketAddr::new(server.ip(), option::dns_dot_port())).await
    }

    /// [`query_dot`] against an explicit address (the port is not forced to 853); tests use a local port.
    #[cfg(feature = "rustls-tls")]
    pub async fn query_dot_on(request: &[u8], target: SocketAddr) -> Result<Vec<u8>> {
        use tokio_rustls::rustls::{
            client::{ServerCertVerified, ServerCertVerifier},
            Certificate, ClientConfig, ServerName,
        };
        struct NoVerify;
        impl ServerCertVerifier for NoVerify {
            fn verify_server_cert(
                &self,
                _end_entity: &Certificate,
                _intermediates: &[Certificate],
                _server_name: &ServerName,
                _scts: &mut dyn Iterator<Item = &[u8]>,
                _ocsp_response: &[u8],
                _now: std::time::SystemTime,
            ) -> std::result::Result<ServerCertVerified, tokio_rustls::rustls::Error> {
                Ok(ServerCertVerified::assertion())
            }
        }
        if request.len() > u16::MAX as usize {
            return Err(anyhow!("dns query too large for TCP framing"));
        }
        let cfg = ClientConfig::builder()
            .with_safe_defaults()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        // leaf's own outbound dial: protect() on Android, OUTBOUND_INTERFACE binding on Windows/macOS, so this
        // connection really leaves on the physical network instead of looping back into the TUN.
        let (tcp, _) = crate::proxy::tcp_dial_task(target).await?;
        let sni = ServerName::try_from("dns.invalid").map_err(|e| anyhow!("sni: {}", e))?;
        let mut tls = connector.connect(sni, tcp).await?;
        let mut framed = Vec::with_capacity(request.len() + 2);
        framed.extend_from_slice(&(request.len() as u16).to_be_bytes());
        framed.extend_from_slice(request);
        tls.write_all(&framed).await?;
        let mut len = [0u8; 2];
        tls.read_exact(&mut len).await?;
        let n = u16::from_be_bytes(len) as usize;
        if n < 12 {
            return Err(anyhow!("dot: response too short ({} bytes)", n));
        }
        let mut resp = vec![0u8; n];
        tls.read_exact(&mut resp).await?;
        Ok(resp)
    }

    /// DoT to one server (see [`query_dot`]).  A server whose DoT failed is not retried over DoT for 60 s, so a
    /// network that blocks 853 costs one short timeout per server, not one per lookup.
    #[cfg(feature = "rustls-tls")]
    async fn try_dot(&self, request: &[u8], host: &str, server: &SocketAddr) -> Result<CacheEntry> {
        use std::collections::HashMap as Map;
        use std::sync::Mutex;
        lazy_static::lazy_static! {
            static ref DOT_FAILED: Mutex<Map<SocketAddr, Instant>> = Mutex::new(Map::new());
        }
        if let Some(t) = DOT_FAILED.lock().unwrap().get(server) {
            if t.elapsed() < Duration::from_secs(60) {
                return Err(anyhow!("dot {} recently failed", server));
            }
        }
        let start = tokio::time::Instant::now();
        let err = match timeout(Duration::from_secs(3), Self::query_dot(request, server)).await {
            Ok(Ok(buf)) => match Self::parse_response(&buf, host, server, start) {
                Ok(mut entry) => {
                    DOT_FAILED.lock().unwrap().remove(server);
                    entry.how = "dot";
                    return Ok(entry);
                }
                Err(e) => e,
            },
            Ok(Err(e)) => e,
            Err(_) => anyhow!("dot {} timed out", server),
        };
        debug!("dot {} for {} failed: {}", server, host, err);
        DOT_FAILED.lock().unwrap().insert(*server, Instant::now());
        Err(err)
    }

    /// One lookup for one record type.
    ///
    /// With DNS_DOT the DoT attempts to every `dns-server` start at once and the first answer wins.  When nothing has
    /// answered after `DNS_TUNNEL_DELAY_MS` (default 300 ms) the tunnel TCP DNS (dns-server + DNS_TUNNEL_EXTRA, over the
    /// SOCKS inbound, see [`query_via_socks`]) joins IN PARALLEL: both keep running and whichever succeeds first is used.
    /// A network that silently drops 853 therefore costs ~300 ms instead of the 3 s DoT time-out, and when DoT works the
    /// tunnel is never touched.  Without DNS_DOT: the original behaviour.
    async fn resolve_one(&self, msg_buf: Vec<u8>, host: &str) -> Result<CacheEntry> {
        let started = Instant::now();
        let r = self.resolve_one_inner(msg_buf, host).await;
        let how = match &r {
            Ok(e) => e.how,
            Err(_) => "fail",
        };
        super::flow_log::note_dns(host, started.elapsed().as_millis() as u64, how);
        r
    }

    async fn resolve_one_inner(&self, msg_buf: Vec<u8>, host: &str) -> Result<CacheEntry> {
        #[cfg(feature = "rustls-tls")]
        if option::dns_dot() {
            let mut all = self.servers.clone();
            for e in option::dns_tunnel_extra() {
                if !all.contains(&e) {
                    all.push(e);
                }
            }
            // Stage 1: DoT.  Stage 2: the tunnel, started after the head start.  Both futures are polled together
            // by select_ok; a failed one is dropped and the others carry on.
            let dot = self.servers.iter().map(|s| {
                Box::pin(self.try_dot(&msg_buf, host, s))
                    as std::pin::Pin<Box<dyn std::future::Future<Output = Result<CacheEntry>> + Send + '_>>
            });
            let delay = Duration::from_millis(option::dns_tunnel_delay_ms());
            let tunnel = all.iter().map(|s| {
                let request = msg_buf.clone();
                let server = *s;
                Box::pin(async move {
                    tokio::time::sleep(delay).await;
                    self.query_task(request, host, &server).await
                }) as std::pin::Pin<Box<dyn std::future::Future<Output = Result<CacheEntry>> + Send + '_>>
            });
            let tasks: Vec<_> = dot.chain(tunnel).collect();
            return select_ok(tasks).await.map(|(entry, _)| entry);
        }
        let tasks: Vec<_> = self
            .servers
            .iter()
            .map(|s| Box::pin(self.query_task(msg_buf.clone(), host, s)))
            .collect();
        select_ok(tasks).await.map(|(entry, _)| entry)
    }

    async fn query_task(
        &self,
        request: Vec<u8>,
        host: &str,
        server: &SocketAddr,
    ) -> Result<CacheEntry> {
        if let Some(socks) = option::dns_via_socks() {
            return self.query_task_via_socks(&socks, request, host, server).await;
        }
        let socket = self.new_udp_socket(server).await?;
        let mut last_err = None;
        for _i in 0..*option::MAX_DNS_RETRIES {
            debug!("looking up host {} on {}", host, server);
            let start = tokio::time::Instant::now();
            match socket.send_to(&request, server).await {
                Ok(_) => {
                    let mut buf = vec![0u8; 512];
                    match timeout(
                        Duration::from_secs(*option::DNS_TIMEOUT),
                        socket.recv_from(&mut buf),
                    )
                    .await
                    {
                        Ok(res) => match res {
                            Ok((n, _)) => {
                                match Self::parse_response(&buf[..n], host, server, start) {
                                    Ok(entry) => return Ok(entry),
                                    Err(e) => {
                                        // broken / error / empty response, no retry
                                        last_err = Some(e);
                                        break;
                                    }
                                }
                            }
                            Err(err) => {
                                last_err = Some(anyhow!("recv failed: {:?}", err));
                                // socket recv_from error, retry
                            }
                        },
                        Err(e) => {
                            last_err = Some(anyhow!("recv timeout: {}", e));
                            // timeout, retry
                        }
                    }
                }
                Err(err) => {
                    last_err = Some(anyhow!("send failed: {:?}", err));
                    // socket send_to error, retry
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow!("all lookup attempts failed")))
    }

    /// Asks every configured server for `host` ON ITS OWN (no racing, no cache) and reports
    /// how each one did: `(server, resolved addresses, elapsed ms, error)`.  Uses the same
    /// protected UDP socket as normal lookups, so it shows what the real resolver would see.
    pub async fn probe_servers(
        &self,
        host: &str,
    ) -> Vec<(SocketAddr, Vec<IpAddr>, u128, Option<String>)> {
        let mut fqdn = host.to_owned();
        fqdn.push('.');
        let name = match Name::from_str(&fqdn) {
            Ok(n) => n,
            Err(e) => {
                return self
                    .servers
                    .iter()
                    .map(|s| (*s, Vec::new(), 0, Some(format!("invalid name: {}", e))))
                    .collect()
            }
        };
        let msg = Self::new_query(name, RecordType::A);
        let buf = match msg.to_vec() {
            Ok(b) => b,
            Err(e) => {
                return self
                    .servers
                    .iter()
                    .map(|s| (*s, Vec::new(), 0, Some(format!("encode: {}", e))))
                    .collect()
            }
        };
        let mut tasks = Vec::with_capacity(self.servers.len());
        for server in &self.servers {
            let buf = buf.clone();
            tasks.push(async move {
                let start = Instant::now();
                let res = self.query_task(buf, host, server).await;
                let ms = start.elapsed().as_millis();
                match res {
                    Ok(entry) => (*server, entry.ips, ms, None),
                    Err(e) => (*server, Vec::new(), ms, Some(e.to_string())),
                }
            });
        }
        futures::future::join_all(tasks).await
    }

    pub fn new_query(name: Name, ty: RecordType) -> Message {
        let mut msg = Message::new();
        msg.add_query(Query::query(name, ty));
        let mut rng = StdRng::from_entropy();
        let id: u16 = rng.gen();
        msg.set_id(id);
        msg.set_op_code(OpCode::Query);
        msg.set_message_type(MessageType::Query);
        msg.set_recursion_desired(true);
        msg
    }

    async fn cache_insert(&self, host: &str, entry: CacheEntry) {
        if entry.ips.is_empty() {
            return;
        }
        match entry.ips[0] {
            IpAddr::V4(..) => self.ipv4_cache.lock().await.put(host.to_owned(), entry),
            IpAddr::V6(..) => self.ipv6_cache.lock().await.put(host.to_owned(), entry),
        };
    }

    async fn get_cached(&self, host: &String) -> Result<Vec<IpAddr>> {
        let mut cached_ips = Vec::new();

        // TODO reduce boilerplates
        match (*crate::option::ENABLE_IPV6, *crate::option::PREFER_IPV6) {
            (true, true) => {
                if let Some(entry) = self.ipv6_cache.lock().await.get(host) {
                    if entry
                        .deadline
                        .checked_duration_since(Instant::now())
                        .is_none()
                    {
                        return Err(anyhow!("entry expired"));
                    }
                    let mut ips = entry.ips.to_vec();
                    cached_ips.append(&mut ips);
                }
                if let Some(entry) = self.ipv4_cache.lock().await.get(host) {
                    if entry
                        .deadline
                        .checked_duration_since(Instant::now())
                        .is_none()
                    {
                        return Err(anyhow!("entry expired"));
                    }
                    let mut ips = entry.ips.to_vec();
                    cached_ips.append(&mut ips);
                }
            }
            (true, false) => {
                if let Some(entry) = self.ipv4_cache.lock().await.get(host) {
                    if entry
                        .deadline
                        .checked_duration_since(Instant::now())
                        .is_none()
                    {
                        return Err(anyhow!("entry expired"));
                    }
                    let mut ips = entry.ips.to_vec();
                    cached_ips.append(&mut ips);
                }
                if let Some(entry) = self.ipv6_cache.lock().await.get(host) {
                    if entry
                        .deadline
                        .checked_duration_since(Instant::now())
                        .is_none()
                    {
                        return Err(anyhow!("entry expired"));
                    }
                    let mut ips = entry.ips.to_vec();
                    cached_ips.append(&mut ips);
                }
            }
            _ => {
                if let Some(entry) = self.ipv4_cache.lock().await.get(host) {
                    if entry
                        .deadline
                        .checked_duration_since(Instant::now())
                        .is_none()
                    {
                        return Err(anyhow!("entry expired"));
                    }
                    let mut ips = entry.ips.to_vec();
                    cached_ips.append(&mut ips);
                }
            }
        }

        if !cached_ips.is_empty() {
            Ok(cached_ips)
        } else {
            Err(anyhow!("empty result"))
        }
    }

    pub async fn lookup(&self, host: &String) -> Result<Vec<IpAddr>> {
        let lookup_start = Instant::now();
        if let Ok(ip) = host.parse::<IpAddr>() {
            trace!(
                "[LEAF-PERF][DNS] literal {} in {}ms",
                host,
                lookup_start.elapsed().as_millis()
            );
            return Ok(vec![ip]);
        }

        if let Ok(ips) = self.get_cached(host).await {
            trace!(
                "[LEAF-PERF][DNS] cache hit {} -> {:?} in {}ms",
                host,
                ips,
                lookup_start.elapsed().as_millis()
            );
            return Ok(ips);
        }

        // Making cache lookup a priority rather than static hosts lookup
        // and insert the static IPs to the cache because there's a chance
        // for the IPs in the cache to be re-ordered.
        if !self.hosts.is_empty() {
            if let Some(ips) = self.hosts.get(host) {
                if !ips.is_empty() {
                    if ips.len() > 1 {
                        let deadline = Instant::now()
                            .checked_add(Duration::from_secs(6000))
                            .unwrap();
                        self.cache_insert(
                            host,
                            CacheEntry {
                                ips: ips.clone(),
                                deadline,
                                how: "static",
                            },
                        )
                        .await;
                    }
                    trace!(
                        "[LEAF-PERF][DNS] hosts hit {} -> {:?} in {}ms",
                        host,
                        ips,
                        lookup_start.elapsed().as_millis()
                    );
                    return Ok(ips.to_vec());
                }
            }
        }

        let mut fqdn = host.to_owned();
        fqdn.push('.');
        let name = match Name::from_str(&fqdn) {
            Ok(n) => n,
            Err(e) => return Err(anyhow!("invalid domain name [{}]: {}", host, e)),
        };

        let mut query_tasks: Vec<
            std::pin::Pin<Box<dyn std::future::Future<Output = Result<CacheEntry>> + Send + '_>>,
        > = Vec::new();

        // TODO reduce boilerplates
        match (*crate::option::ENABLE_IPV6, *crate::option::PREFER_IPV6) {
            (true, true) => {
                let msg = Self::new_query(name.clone(), RecordType::AAAA);
                let msg_buf = match msg.to_vec() {
                    Ok(b) => b,
                    Err(e) => return Err(anyhow!("encode message to buffer failed: {}", e)),
                };
                query_tasks.push(Box::pin(self.resolve_one(msg_buf.clone(), host)));

                let msg = Self::new_query(name.clone(), RecordType::A);
                let msg_buf = match msg.to_vec() {
                    Ok(b) => b,
                    Err(e) => return Err(anyhow!("encode message to buffer failed: {}", e)),
                };
                query_tasks.push(Box::pin(self.resolve_one(msg_buf.clone(), host)));
            }
            (true, false) => {
                let msg = Self::new_query(name.clone(), RecordType::A);
                let msg_buf = match msg.to_vec() {
                    Ok(b) => b,
                    Err(e) => return Err(anyhow!("encode message to buffer failed: {}", e)),
                };
                query_tasks.push(Box::pin(self.resolve_one(msg_buf.clone(), host)));

                let msg = Self::new_query(name.clone(), RecordType::AAAA);
                let msg_buf = match msg.to_vec() {
                    Ok(b) => b,
                    Err(e) => return Err(anyhow!("encode message to buffer failed: {}", e)),
                };
                query_tasks.push(Box::pin(self.resolve_one(msg_buf.clone(), host)));
            }
            _ => {
                let msg = Self::new_query(name.clone(), RecordType::A);
                let msg_buf = match msg.to_vec() {
                    Ok(b) => b,
                    Err(e) => return Err(anyhow!("encode message to buffer failed: {}", e)),
                };
                query_tasks.push(Box::pin(self.resolve_one(msg_buf.clone(), host)));
            }
        }

        let mut ips = Vec::new();
        let mut last_err = None;

        for v in futures::future::join_all(query_tasks).await {
            match v {
                Ok(mut v) => {
                    self.cache_insert(host, v.clone()).await;
                    ips.append(&mut v.ips);
                }
                Err(e) => {
                    trace!(
                        "[LEAF-PERF][DNS] query branch failed {} in {}ms: {}",
                        host,
                        lookup_start.elapsed().as_millis(),
                        e
                    );
                    last_err = Some(anyhow!("all dns servers failed, last error: {}", e))
                }
            }
        }

        if !ips.is_empty() {
            trace!(
                "[LEAF-PERF][DNS] resolved {} -> {:?} in {}ms",
                host,
                ips,
                lookup_start.elapsed().as_millis()
            );
            return Ok(ips);
        }

        trace!(
            "[LEAF-PERF][DNS] failed {} in {}ms",
            host,
            lookup_start.elapsed().as_millis()
        );
        Err(last_err.unwrap_or_else(|| anyhow!("could not resolve to any address")))
    }

    pub async fn lookup_real(&self, host: &String) -> Result<Vec<IpAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let mut ips = self.lookup(host).await?;
        let original_len = ips.len();
        ips.retain(|ip| !Self::is_fake_dns_ip(ip));
        if !ips.is_empty() {
            if ips.len() != original_len {
                trace!(
                    "[LEAF-PERF][DNS] real lookup filtered fake DNS cache {} -> {:?}",
                    host, ips
                );
            }
            return Ok(ips);
        }

        self.ipv4_cache.lock().await.pop(host);
        self.ipv6_cache.lock().await.pop(host);
        trace!(
            "[LEAF-PERF][DNS] real lookup dropped fake-only cache for {}, querying upstream",
            host
        );
        let mut ips = self.lookup(host).await?;
        ips.retain(|ip| !Self::is_fake_dns_ip(ip));
        if ips.is_empty() {
            return Err(anyhow!("real lookup returned only fake DNS IPs"));
        }
        Ok(ips)
    }
}

impl UdpConnector for DnsClient {}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn probe_servers_reports_each_dead_server_separately() {
        // Keep the test fast: these are read once, before the first lookup.
        std::env::set_var("DNS_TIMEOUT", "1");
        std::env::set_var("MAX_DNS_RETRIES", "1");
        let mut dns = crate::config::Dns::new();
        dns.servers.push("192.0.2.1".to_string()); // TEST-NET-1, never answers
        dns.servers.push("192.0.2.2".to_string());
        let client = DnsClient::new(&protobuf::SingularPtrField::some(dns)).unwrap();
        let res = client.probe_servers("www.example.com").await;
        assert_eq!(res.len(), 2);
        for (_, ips, _, err) in &res {
            assert!(ips.is_empty());
            assert!(err.is_some());
        }
    }
}
