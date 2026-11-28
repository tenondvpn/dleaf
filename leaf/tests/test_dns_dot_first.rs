// When DoT answers inside the head start, the tunnel is never asked.  Own binary: options are read once per process.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::{Certificate, PrivateKey, ServerConfig};
use tokio_rustls::TlsAcceptor;
use trust_dns_proto::op::{header::MessageType, Message, ResponseCode};
use trust_dns_proto::rr::{record_data::RData, Record, RecordType};

use leaf::app::dns_client::DnsClient;

fn answer(query: &[u8], ip: Ipv4Addr) -> Vec<u8> {
    let req = Message::from_vec(query).unwrap();
    let q = req.queries()[0].clone();
    let mut resp = Message::new();
    resp.set_id(req.id()).set_message_type(MessageType::Response).set_response_code(ResponseCode::NoError);
    resp.add_query(q.clone());
    let mut rec = Record::new();
    rec.set_name(q.name().clone()).set_rr_type(RecordType::A).set_ttl(60).set_rdata(RData::A(ip));
    resp.add_answer(rec);
    resp.to_vec().unwrap()
}

#[tokio::test]
async fn working_dot_wins_and_the_tunnel_is_not_touched() {
    // fake DoT (TLS) server answering 198.51.100.1
    let cert = rcgen::generate_simple_self_signed(vec!["dns.example".to_string()]).unwrap();
    let cfg = ServerConfig::builder()
        .with_safe_defaults()
        .with_no_client_auth()
        .with_single_cert(vec![Certificate(cert.serialize_der().unwrap())], PrivateKey(cert.serialize_private_key_der()))
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let dot = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dot_port = dot.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (s, _) = match dot.accept().await { Ok(v) => v, Err(_) => return };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let mut tls = match acceptor.accept(s).await { Ok(t) => t, Err(_) => return };
                let mut len = [0u8; 2];
                if tls.read_exact(&mut len).await.is_err() { return; }
                let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                tls.read_exact(&mut q).await.unwrap();
                let out = answer(&q, Ipv4Addr::new(198, 51, 100, 1));
                let mut f = (out.len() as u16).to_be_bytes().to_vec();
                f.extend_from_slice(&out);
                tls.write_all(&f).await.unwrap();
            });
        }
    });

    // a SOCKS side that counts how often it is asked (and would answer differently)
    let hits = Arc::new(AtomicUsize::new(0));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks: SocketAddr = l.local_addr().unwrap();
    let h2 = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match l.accept().await { Ok(v) => v, Err(_) => return };
            h2.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                let _ = s.read_exact(&mut g).await;
            });
        }
    });

    std::env::set_var("DNS_DOT", "1");
    std::env::set_var("DNS_DOT_PORT", dot_port.to_string());
    std::env::set_var("DNS_VIA_SOCKS", socks.to_string());
    std::env::set_var("DNS_TUNNEL_EXTRA", "203.0.113.53");
    std::env::set_var("DNS_TUNNEL_DELAY_MS", "600");
    std::env::set_var("DNS_TIMEOUT", "3");
    std::env::set_var("MAX_DNS_RETRIES", "1");

    let mut dns = leaf::config::Dns::new();
    dns.servers.push("127.0.0.1".to_string());
    let client = DnsClient::new(&protobuf::SingularPtrField::some(dns)).unwrap();
    let ips = client.lookup(&"www.example.com".to_string()).await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))], "the DoT answer is the one used");
    // give a (wrongly) started tunnel attempt time to show up
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0, "DoT answered in time: the tunnel must not have been asked");
}
