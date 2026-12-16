// With FLOW_LOG unset nothing is recorded (the default, so normal use pays nothing).
use leaf::app::flow_log;
use leaf::session::{Network, Session, SocksAddr};

#[test]
fn nothing_is_recorded_unless_enabled() {
    let s = Session { network: Network::Tcp, destination: SocksAddr::Domain("a.example.com".to_string(), 443), ..Default::default() };
    flow_log::record(&s, "Direct", "pac-site", 1, Some(1), true);
    assert_eq!(flow_log::len(), 0);
    assert_eq!(flow_log::drain(), "");
}
