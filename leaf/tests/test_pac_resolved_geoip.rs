// Router: a domain that site.dat does not know is decided by the GeoIP of its TRUSTED resolution.
//
// PAC_MODE / LOCAL_COUNTRY / ASSET_LOCATION / DNS_DOT are read once per process, so this is its own test binary with
// a single test.  The "DoT server" is a fake local resolver; DNS_VIA_SOCKS points at a fake SOCKS5 that also answers
// DNS (the same trusted path as production's tunnel stage), so the answers are controlled and need no network.
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use trust_dns_proto::op::{header::MessageType, Message, ResponseCode};
use trust_dns_proto::rr::{record_data::RData, Record, RecordType};

use leaf::app::router::Router;
use leaf::session::{Session, SocksAddr};

fn answer(query: &[u8], cn: Ipv4Addr, foreign: Ipv4Addr) -> Vec<u8> {
    let req = Message::from_vec(query).unwrap();
    let q = req.queries()[0].clone();
    // names containing "cnhost" resolve to a Chinese address, everything else to a foreign one
    let ip = if q.name().to_ascii().contains("cnhost") { cn } else { foreign };
    let mut resp = Message::new();
    resp.set_id(req.id())
        .set_message_type(MessageType::Response)
        .set_response_code(ResponseCode::NoError);
    resp.add_query(q.clone());
    let mut rec = Record::new();
    rec.set_name(q.name().clone()).set_rr_type(RecordType::A).set_ttl(60).set_rdata(RData::A(ip));
    resp.add_answer(rec);
    resp.to_vec().unwrap()
}

async fn fake_socks_dns(cn: Ipv4Addr, foreign: Ipv4Addr) -> SocketAddr {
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
                let out = answer(&q, cn, foreign);
                let mut f = (out.len() as u16).to_be_bytes().to_vec();
                f.extend_from_slice(&out);
                let _ = s.write_all(&f).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn a_domain_site_dat_does_not_know_goes_direct_only_when_its_trusted_answer_is_local() {
    let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..").join("..").join("p2p-network").join("p2p_vpn").join("assets").join("leaf");
    if !assets.join("geo.mmdb").exists() {
        eprintln!("skipping: no geo.mmdb under {:?}", assets);
        return;
    }
    // 114.114.114.114 is a Chinese address, 8.8.8.8 is not.
    let socks = fake_socks_dns(Ipv4Addr::new(114, 114, 114, 114), Ipv4Addr::new(8, 8, 8, 8)).await;
    std::env::set_var("ASSET_LOCATION", &assets);
    std::env::set_var("PAC_MODE", "1"); // what the host apps really set
    std::env::set_var("LOCAL_COUNTRY", "cn");
    std::env::set_var("PAC_DIRECT_TAG", "Direct");
    std::env::set_var("DNS_DOT", "1"); // marks the resolver as trusted for routing
    std::env::set_var("DNS_VIA_SOCKS", socks.to_string());
    std::env::set_var("DNS_TUNNEL_EXTRA", "203.0.113.53");
    std::env::set_var("DNS_TIMEOUT", "2");
    std::env::set_var("MAX_DNS_RETRIES", "1");

    let mut dns = leaf::config::Dns::new();
    dns.servers.push("127.0.0.2".to_string()); // 127.0.0.2:853 is closed, so DoT fails and the tunnel stage answers
    let router_dns;
    let client = Arc::new(tokio::sync::RwLock::new(
        leaf::app::dns_client::DnsClient::new(&protobuf::SingularPtrField::some(dns)).unwrap(),
    ));
    router_dns = client.clone();
    let mut router_cfg = leaf::config::Router::new();
    router_cfg.domain_resolve = true;
    let router = Router::new(&mut protobuf::SingularPtrField::some(router_cfg), client);

    eprintln!("pac_state = {:?}", router.pac_state());
    let route = |host: &str| {
        let sess = Session { destination: SocksAddr::Domain(host.to_string(), 443), ..Default::default() };
        let r = &router;
        async move { r.pick_route(&sess).await.map(|t| t.clone()).unwrap_or_else(|_| "SS(default)".to_string()) }
    };

    // Diagnostics: what does the resolver say, and is that address Chinese in this geo.mmdb?
    let dbg = client_probe(&assets).await;
    eprintln!("{}", dbg);
    {
        let t = std::time::Instant::now();
        let r = router_dns.read().await.lookup(&"warmup.cnhost-example.net".to_string()).await;
        eprintln!("direct lookup: {:?} in {:?}", r, t.elapsed());
    }
    let t = std::time::Instant::now();
    let direct = route("warmup2.cnhost-example.net").await;
    eprintln!("first unknown-domain route: {:?} in {:?}", direct, t.elapsed());
    let t = std::time::Instant::now();
    let again = route("second.cnhost-example.net").await;
    eprintln!("second unknown-domain route: {:?} in {:?}", again, t.elapsed());
    // Known to site.dat: direct without needing DNS.
    assert_eq!(route("www.baidu.com").await, "Direct");
    // Unknown to site.dat, but the trusted answer is a Chinese address: direct.
    assert_eq!(route("app.cnhost-unlisted-example.net").await, "Direct");
    // Unknown to site.dat and the trusted answer is foreign: stays on the proxy (the default outbound).
    assert_eq!(route("app.foreignhost-unlisted-example.net").await, "SS(default)");
    let _ = (IpAddr::V4(Ipv4Addr::LOCALHOST), SocksAddr::Domain(String::new(), 0));
}

async fn client_probe(assets: &std::path::Path) -> String {
    let r = maxminddb::Reader::open_readfile(assets.join("geo.mmdb")).unwrap();
    let mut out = String::new();
    for ip in ["114.114.114.114", "223.5.5.5", "8.8.8.8", "1.2.3.4"] {
        let c: Result<maxminddb::geoip2::Country, _> = r.lookup(ip.parse::<IpAddr>().unwrap());
        out += &format!("mmdb {} -> {:?}\n", ip, c.ok().and_then(|c| c.country).and_then(|c| c.iso_code));
    }
    out
}
