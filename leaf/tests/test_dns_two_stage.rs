// DnsClient two-stage lookup (DNS_DOT=1 + DNS_VIA_SOCKS + DNS_TUNNEL_EXTRA).  These options are read once per process,
// so this lives in its own test binary and holds a single test.
//
// DoT goes to <ip>:853, which a test cannot bind, so what is proven here is the part that does not need a port:
// every dns-server's DoT fails (nothing listens on 853 of the loopback address), and the lookup then goes through the
// SOCKS inbound to dns-server AND the extra server, i.e. the tunnel stage asks 127.0.0.2 plus 203.0.113.53.
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use trust_dns_proto::op::{header::MessageType, Message, ResponseCode};
use trust_dns_proto::rr::{record_data::RData, Record, RecordType};

use leaf::app::dns_client::DnsClient;

fn answer(query: &[u8]) -> Vec<u8> {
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
        .set_rdata(RData::A(Ipv4Addr::new(203, 0, 113, 77)));
    resp.add_answer(rec);
    resp.to_vec().unwrap()
}

#[tokio::test]
async fn all_dot_failing_falls_back_to_the_tunnel_with_the_extra_servers() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks = l.local_addr().unwrap();
    let targets: Arc<Mutex<Vec<Ipv4Addr>>> = Arc::new(Mutex::new(Vec::new()));
    let t2 = targets.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match l.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let t = t2.clone();
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                if s.read_exact(&mut g).await.is_err() {
                    return;
                }
                s.write_all(&[0x05, 0x00]).await.unwrap();
                let mut r = [0u8; 10];
                s.read_exact(&mut r).await.unwrap();
                t.lock().await.push(Ipv4Addr::new(r[4], r[5], r[6], r[7]));
                s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.unwrap();
                let mut len = [0u8; 2];
                s.read_exact(&mut len).await.unwrap();
                let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut q).await.unwrap();
                let out = answer(&q);
                let mut f = (out.len() as u16).to_be_bytes().to_vec();
                f.extend_from_slice(&out);
                let _ = s.write_all(&f).await;
            });
        }
    });
    std::env::set_var("DNS_DOT", "1");
    std::env::set_var("DNS_VIA_SOCKS", socks.to_string());
    std::env::set_var("DNS_TUNNEL_EXTRA", "203.0.113.53");
    std::env::set_var("DNS_TIMEOUT", "2");
    std::env::set_var("MAX_DNS_RETRIES", "1");

    let mut dns = leaf::config::Dns::new();
    dns.servers.push("127.0.0.2".to_string()); // 127.0.0.2:853: closed, DoT fails at once
    let client = DnsClient::new(&protobuf::SingularPtrField::some(dns)).unwrap();
    let ips = client.lookup(&"www.example.com".to_string()).await.unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77))]);

    // The tunnel stage was reached (DoT could not answer) and it asked the extra server as well as dns-server.
    // select_ok returns on the first success, so the second target may or may not have connected yet: give it a moment.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let seen = targets.lock().await.clone();
    assert!(
        seen.contains(&Ipv4Addr::new(127, 0, 0, 2)) && seen.contains(&Ipv4Addr::new(203, 0, 113, 53)),
        "tunnel stage targets: {:?}",
        seen
    );
}
