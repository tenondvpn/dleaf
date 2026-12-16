// DNS_DOT + DNS_VIA_SOCKS: the tunnel TCP DNS joins after DNS_TUNNEL_DELAY_MS instead of waiting for every DoT attempt
// to time out.  The DoT "server" here accepts the TCP connection and then never speaks (what a network that silently
// drops 853 looks like); the SOCKS side answers at once.  Options are read once per process: own binary, one test.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use trust_dns_proto::op::{header::MessageType, Message, ResponseCode};
use trust_dns_proto::rr::{record_data::RData, Record, RecordType};

use leaf::app::dns_client::DnsClient;

fn answer(query: &[u8]) -> Vec<u8> {
    let req = Message::from_vec(query).unwrap();
    let q = req.queries()[0].clone();
    let mut resp = Message::new();
    resp.set_id(req.id()).set_message_type(MessageType::Response).set_response_code(ResponseCode::NoError);
    resp.add_query(q.clone());
    let mut rec = Record::new();
    rec.set_name(q.name().clone()).set_rr_type(RecordType::A).set_ttl(60).set_rdata(RData::A(Ipv4Addr::new(203, 0, 113, 99)));
    resp.add_answer(rec);
    resp.to_vec().unwrap()
}

async fn fake_socks_dns() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match l.accept().await { Ok(v) => v, Err(_) => return };
            tokio::spawn(async move {
                let mut g = [0u8; 3];
                if s.read_exact(&mut g).await.is_err() { return; }
                s.write_all(&[0x05, 0x00]).await.unwrap();
                let mut r = [0u8; 10];
                s.read_exact(&mut r).await.unwrap();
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
    addr
}

/// Accepts and then stays silent for the whole test.
async fn silent_dot() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut keep = Vec::new();
        loop {
            match l.accept().await {
                Ok((s, _)) => keep.push(s), // hold it open, never answer, never close
                Err(_) => return,
            }
        }
    });
    port
}

#[tokio::test]
async fn a_silent_dot_does_not_hold_the_tunnel_answer_back() {
    let socks = fake_socks_dns().await;
    let dot_port = silent_dot().await;
    std::env::set_var("DNS_DOT", "1");
    std::env::set_var("DNS_DOT_PORT", dot_port.to_string());
    std::env::set_var("DNS_VIA_SOCKS", socks.to_string());
    std::env::set_var("DNS_TUNNEL_EXTRA", "203.0.113.53");
    std::env::set_var("DNS_TUNNEL_DELAY_MS", "300");
    std::env::set_var("DNS_TIMEOUT", "5");
    std::env::set_var("MAX_DNS_RETRIES", "1");

    let mut dns = leaf::config::Dns::new();
    dns.servers.push("127.0.0.1".to_string());
    let client = DnsClient::new(&protobuf::SingularPtrField::some(dns)).unwrap();

    let t = Instant::now();
    let ips = client.lookup(&"www.example.com".to_string()).await.unwrap();
    let took = t.elapsed();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))]);
    // The tunnel joins at 300 ms and answers at once: well under the 3 s a DoT time-out would cost.
    assert!(took >= Duration::from_millis(250), "the tunnel must wait for the head start, took {:?}", took);
    assert!(took < Duration::from_millis(1500), "the silent DoT held the answer back for {:?}", took);
}
