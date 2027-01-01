//! Load a sample ruleset into the current network namespace, for comparing
//! `nft list ruleset` with what the same policy looked like as text. Run it
//! in a throwaway one: `unshare -Urn cargo run --example render`.
use ownlab_net::firewall::{Endpoint, Policy, Proto};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let ip = |s: &str| s.parse().unwrap();
    let ip6 = |s: &str| s.parse::<std::net::Ipv6Addr>().unwrap();
    let p = Policy {
        endpoints: vec![
            Endpoint {
                tap: "tiabc".into(),
                ip: ip("10.80.0.2"),
                ip6: Some(ip6("fd00:0:0:1::2")),
                project: "default".into(),
            },
            Endpoint {
                tap: "tidef".into(),
                ip: ip("10.80.0.3"),
                ip6: Some(ip6("fd00:0:0:1::3")),
                project: "default".into(),
            },
        ],
        allow: vec![(ip6("fd00:0:0:1::2"), ip6("fd00:0:0:1::3"), Proto::Tcp, 5432)],
        allow_any: vec![(ip6("fd00:0:0:2::2"), ip6("fd00:0:0:2::3"))],
        egress: vec![(
            ip("10.80.0.2"),
            "1.2.3.0/24".parse().unwrap(),
            Proto::Tcp,
            443,
        )],
        egress_any: vec![(ip("10.80.0.3"), Proto::Udp, 53)],
        egress6: vec![(
            ip6("fd00:0:0:1::2"),
            "2606:4700::/32".parse().unwrap(),
            Proto::Tcp,
            443,
        )],
        egress_any6: vec![(ip6("fd00:0:0:1::3"), Proto::Tcp, 443)],
        s3_clients: vec![ip("10.80.0.2")],
        tailnet: vec![ip6("fd00:0:0:1::2")],
        hosts: vec![(ip("10.80.0.2"), "api.stripe.com".into(), Proto::Tcp, 443)],
    };
    let firewall = ownlab_net::firewall::Firewall::new().unwrap();
    firewall.apply(&p).await.unwrap();
}
