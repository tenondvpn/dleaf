// flow_log: FLOW_LOG / FLOW_LOG_CAP are read once per process, so this is its own test binary with one test.
use leaf::app::flow_log;
use leaf::session::{Network, Session, SocksAddr};

fn sess(host: &str, port: u16, net: Network) -> Session {
    Session { network: net, destination: SocksAddr::Domain(host.to_string(), port), ..Default::default() }
}

#[test]
fn records_drains_and_is_bounded() {
    std::env::set_var("FLOW_LOG", "1");
    std::env::set_var("FLOW_LOG_CAP", "3");

    assert_eq!(flow_log::len(), 0);
    for i in 0..5 {
        flow_log::record_with_bytes(&sess(&format!("h{}.example.com", i), 443, Network::Tcp), "Direct", "pac-site", 2, Some(30 + i), true, 100, 2000);
    }
    // bounded: only the 3 newest survive
    assert_eq!(flow_log::len(), 3);

    let out = flow_log::drain();
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{}", out);
    assert!(lines[0].contains("\"host\":\"h2.example.com\""), "{}", lines[0]);
    assert!(lines[2].contains("\"host\":\"h4.example.com\""), "{}", lines[2]);
    assert!(lines[0].contains("\"route\":\"Direct\"") && lines[0].contains("\"why\":\"pac-site\""));
    assert!(lines[0].contains("\"up\":100") && lines[0].contains("\"down\":2000") && lines[0].contains("\"connect_ms\":32"));
    // drained = emptied, so a record is reported once
    assert_eq!(flow_log::len(), 0);
    assert_eq!(flow_log::drain(), "");

    // failures and UDP are recorded too; a failed connect has connect_ms null
    flow_log::record(&sess("bad.example.com", 80, Network::Tcp), "SS", "default", 2003, None, false);
    flow_log::record(&sess("q.example.com", 443, Network::Udp), "SS", "default", 1, Some(10), true);
    let out = flow_log::drain();
    assert!(out.contains("\"connect_ms\":null") && out.contains("\"ok\":false") && out.contains("\"route_ms\":2003"), "{}", out);
    assert!(out.contains("\"net\":\"udp\""), "{}", out);

    // a quote or control character in a host can never break the JSON line
    flow_log::record(&sess("we\"ird\nhost", 1, Network::Tcp), "SS", "default", 0, Some(1), true);
    let out = flow_log::drain();
    assert_eq!(out.lines().count(), 1, "{:?}", out);
    assert!(out.contains("we\\\"ird host"), "{}", out);

    // DNS timing: a real lookup noted for a host shows up on the next record for it, once; no note = a cache hit.
    flow_log::note_dns("dns.example.com", 1234, "tunnel");
    flow_log::record(&sess("dns.example.com", 443, Network::Tcp), "Direct", "rule", 0, Some(40), true);
    flow_log::record(&sess("dns.example.com", 443, Network::Tcp), "Direct", "rule", 0, Some(41), true);
    let out = flow_log::drain();
    let l: Vec<&str> = out.lines().collect();
    assert!(l[0].contains("\"dns_ms\":1234") && l[0].contains("\"dns\":\"tunnel\""), "{}", l[0]);
    assert!(l[1].contains("\"dns_ms\":null") && l[1].contains("\"dns\":\"cache\""), "{}", l[1]);
}
