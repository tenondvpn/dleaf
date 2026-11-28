// DnsClient::query_via_socks: SOCKS5 CONNECT + TCP DNS, against a fake SOCKS server that also plays the DNS server.
//
// Not a full two-instance leaf setup on purpose: this checks the parts that are new (the SOCKS handshake, the target
// the proxy is asked to connect to, the 2-byte TCP DNS framing, and failing instead of falling back to plain UDP when
// the proxy is gone).  Whether the routing rules then send the session through the tunnel is a matter of the config
// (`PORT-RANGE, 53-53, SS` first) and is checked against leaf's own conf parser separately.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use trust_dns_proto::op::{header::MessageType, Message, ResponseCode};
use trust_dns_proto::rr::{record_data::RData, Name, Record, RecordType};

use leaf::app::dns_client::DnsClient;

fn dns_answer(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
    let req = Message::from_vec(query).unwrap();
    let mut resp = Message::new();
    resp.set_id(req.id())
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError);
    let q = req.queries()[0].clone();
    resp.add_query(q.clone());
    let mut rec = Record::new();
    rec.set_name(q.name().clone())
        .set_rr_type(RecordType::A)
        .set_ttl(60)
        .set_rdata(RData::A(ip));
    resp.add_answer(rec);
    resp.to_vec().unwrap()
}

/// Returns the listen address and the CONNECT target the client asked for.
async fn fake_socks_dns() -> (SocketAddr, Arc<Mutex<Option<(Ipv4Addr, u16)>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen: Arc<Mutex<Option<(Ipv4Addr, u16)>>> = Arc::new(Mutex::new(None));
    let seen2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match l.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let seen = seen2.clone();
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                s.read_exact(&mut g).await.unwrap();
                assert_eq!(g, [0x05, 0x01, 0x00]);
                s.write_all(&[0x05, 0x00]).await.unwrap();
                let mut r = [0u8; 10];
                s.read_exact(&mut r).await.unwrap();
                assert_eq!(&r[..4], &[0x05, 0x01, 0x00, 0x01]);
                *seen.lock().await = Some((
                    Ipv4Addr::new(r[4], r[5], r[6], r[7]),
                    u16::from_be_bytes([r[8], r[9]]),
                ));
                s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
                let mut len = [0u8; 2];
                s.read_exact(&mut len).await.unwrap();
                let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut q).await.unwrap();
                let out = dns_answer(&q, Ipv4Addr::new(203, 0, 113, 7));
                let mut framed = (out.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&out);
                s.write_all(&framed).await.unwrap();
            });
        }
    });
    (addr, seen)
}

#[tokio::test]
async fn the_proxy_is_asked_to_connect_to_the_dns_server_and_the_answer_is_parsed() {
    let (socks, seen) = fake_socks_dns().await;
    let server: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let req = DnsClient::new_query(Name::from_str("www.example.com.").unwrap(), RecordType::A)
        .to_vec()
        .unwrap();
    let resp = DnsClient::query_via_socks(&socks, &req, &server)
        .await
        .unwrap();
    // The CONNECT target is the DNS server itself (8.8.8.8:53), not the loopback fake that answered.
    assert_eq!(*seen.lock().await, Some((Ipv4Addr::new(8, 8, 8, 8), 53)));
    let entry = DnsClient::parse_response(
        &resp,
        "www.example.com",
        &server,
        tokio::time::Instant::now(),
    )
    .unwrap();
    assert_eq!(entry.ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
}

#[tokio::test]
async fn a_dead_proxy_is_an_error_and_never_a_plain_udp_fallback() {
    // Nothing listens on port 1.  query_via_socks never opens a UDP socket, so it can only succeed through a proxy.
    let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let req = DnsClient::new_query(Name::from_str("other.example.com.").unwrap(), RecordType::A)
        .to_vec()
        .unwrap();
    let res = DnsClient::query_via_socks(&dead, &req, &"8.8.8.8:53".parse().unwrap()).await;
    assert!(res.is_err(), "expected an error, got {:?}", res);
}

#[test]
fn an_error_response_and_an_empty_answer_are_errors() {
    let server: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let now = tokio::time::Instant::now();
    // NXDOMAIN
    let req = DnsClient::new_query(Name::from_str("nx.example.com.").unwrap(), RecordType::A);
    let mut nx = Message::new();
    nx.set_id(req.id())
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NXDomain);
    assert!(
        DnsClient::parse_response(&nx.to_vec().unwrap(), "nx.example.com", &server, now).is_err()
    );
    // NOERROR with no records
    let mut empty = Message::new();
    empty
        .set_id(req.id())
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError);
    assert!(
        DnsClient::parse_response(&empty.to_vec().unwrap(), "nx.example.com", &server, now)
            .is_err()
    );
    // garbage
    assert!(DnsClient::parse_response(&[1, 2, 3], "x", &server, now).is_err());
}

// DNS_VIA_SOCKS is read once per process (lazy_static), so this runs in its own test binary invocation order-independent:
// it is the only test in this file that sets it, and it sets it before DnsClient is first used.
#[tokio::test]
async fn lookup_uses_the_proxy_when_dns_via_socks_is_set() {
    let (socks, seen) = fake_socks_dns().await;
    std::env::set_var("DNS_VIA_SOCKS", socks.to_string());
    std::env::set_var("DNS_TIMEOUT", "2");
    std::env::set_var("MAX_DNS_RETRIES", "1");
    let mut dns = leaf::config::Dns::new();
    dns.servers.push("8.8.8.8".to_string());
    let client = DnsClient::new(&protobuf::SingularPtrField::some(dns)).unwrap();
    let ips = client
        .lookup(&"www.example.com".to_string())
        .await
        .unwrap();
    // The answer is the fake's 203.0.113.7: a plain UDP query to the real 8.8.8.8 could never return that, so the
    // lookup went through the proxy; and the proxy was asked for 8.8.8.8:53.
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]);
    assert_eq!(*seen.lock().await, Some((Ipv4Addr::new(8, 8, 8, 8), 53)));
}

// ---- DoT (DNS over TLS) ----
// query_dot_on: TLS handshake with an unverified self-signed certificate (public resolvers have no IP SAN), then
// TCP-framed DNS inside it.  The server here is a local TLS listener that answers like a resolver.
mod dot {
    use super::*;
    use std::sync::Arc;
    use tokio_rustls::rustls::{Certificate, PrivateKey, ServerConfig};
    use tokio_rustls::TlsAcceptor;

    async fn fake_dot() -> SocketAddr {
        let cert = rcgen::generate_simple_self_signed(vec!["dns.example".to_string()]).unwrap();
        let cfg = ServerConfig::builder()
            .with_safe_defaults()
            .with_no_client_auth()
            .with_single_cert(
                vec![Certificate(cert.serialize_der().unwrap())],
                PrivateKey(cert.serialize_private_key_der()),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (s, _) = match l.accept().await {
                    Ok(v) => v,
                    Err(_) => return,
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let mut tls = match acceptor.accept(s).await {
                        Ok(t) => t,
                        Err(_) => return,
                    };
                    let mut len = [0u8; 2];
                    if tls.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                    tls.read_exact(&mut q).await.unwrap();
                    let out = dns_answer(&q, Ipv4Addr::new(198, 51, 100, 9));
                    let mut framed = (out.len() as u16).to_be_bytes().to_vec();
                    framed.extend_from_slice(&out);
                    tls.write_all(&framed).await.unwrap();
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn dot_query_gets_the_answer_through_tls_without_verifying_the_certificate() {
        let addr = fake_dot().await;
        let req = DnsClient::new_query(Name::from_str("dot.example.com.").unwrap(), RecordType::A)
            .to_vec()
            .unwrap();
        let resp = DnsClient::query_dot_on(&req, addr).await.unwrap();
        let entry = DnsClient::parse_response(&resp, "dot.example.com", &addr, tokio::time::Instant::now()).unwrap();
        assert_eq!(entry.ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]);
    }

    #[tokio::test]
    async fn dot_to_a_closed_port_is_an_error() {
        let req = DnsClient::new_query(Name::from_str("dot.example.com.").unwrap(), RecordType::A)
            .to_vec()
            .unwrap();
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        assert!(DnsClient::query_dot_on(&req, dead).await.is_err());
    }

    #[tokio::test]
    async fn dot_to_a_plain_tcp_server_is_an_error_not_a_hang() {
        // Accepts TCP but never speaks TLS: the handshake must fail/time out instead of returning data.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.write_all(b"HTTP/1.0 400 not tls\r\n\r\n").await;
        });
        let req = DnsClient::new_query(Name::from_str("dot.example.com.").unwrap(), RecordType::A)
            .to_vec()
            .unwrap();
        let r = tokio::time::timeout(std::time::Duration::from_secs(5), DnsClient::query_dot_on(&req, addr)).await;
        assert!(matches!(r, Ok(Err(_))), "{:?}", r.map(|x| x.map(|v| v.len())));
    }
}
