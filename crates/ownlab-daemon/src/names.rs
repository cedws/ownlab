//! Names under `ownlab.internal`, which the DNS server answers itself.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use ownlab_api::name::Name;
use ownlab_api::status::InstanceState;
use ownlab_net::dns::Answer;

use crate::daemon::Instance;

const DOMAIN: &str = "ownlab.internal";

/// A name under `ownlab.internal`, without that.
#[derive(Debug, Clone, Copy)]
pub struct Internal<'a>(&'a str);

/// What a name asks for, if it is an internal one. Those are never looked up
/// anywhere else.
pub fn internal(name: &str) -> Option<Internal<'_>> {
    if name == DOMAIN {
        return Some(Internal(""));
    }
    let rel = name.strip_suffix(DOMAIN)?.strip_suffix('.')?;
    Some(Internal(rel))
}

impl<'a> Internal<'a> {
    /// `<workload>.<within>` or `<instance>.<workload>.<within>`.
    fn labels(self) -> Option<(Option<&'a str>, &'a str, &'a str)> {
        let labels: Vec<&str> = self.0.split('.').collect();
        match labels.as_slice() {
            [w, p] => Some((None, *w, *p)),
            [i, w, p] => Some((Some(*i), *w, *p)),
            _ => None,
        }
    }

    /// The instance (if it names one), project, and workload.
    pub fn of_project(self) -> Option<(Option<&'a str>, Name, Name)> {
        let (instance, workload, project) = self.labels()?;
        Some((instance, project.parse().ok()?, workload.parse().ok()?))
    }
}

/// The running instances of a workload, or only the one of that name.
pub fn running<'a>(
    instances: &'a BTreeMap<String, Instance>,
    project: &'a Name,
    workload: &'a Name,
    instance: Option<&'a str>,
) -> impl Iterator<Item = &'a Instance> {
    instances.values().filter(move |i| {
        i.live()
            && i.belongs_to(project, workload)
            && instance.is_none_or(|n| n == i.status.name)
            && matches!(
                i.status.state,
                InstanceState::Running | InstanceState::Starting
            )
    })
}

pub fn records(ips: impl Iterator<Item = Ipv6Addr>) -> Answer {
    let ips: Vec<IpAddr> = ips.map(IpAddr::V6).collect();
    if ips.is_empty() {
        Answer::NxDomain
    } else {
        Answer::Records(ips)
    }
}

/// The answer to the instance `me`: the host's own services, and instances of
/// its own project, by their IPv6 address only: that is how instances reach
/// each other.
pub fn answer(instances: &BTreeMap<String, Instance>, me: &Instance, asked: Internal) -> Answer {
    if asked.0 == "metadata" {
        return Answer::Records(vec![ownlab_net::METADATA_IP.into()]);
    }
    if asked.0.split('.').next_back() == Some("s3") {
        return Answer::Records(vec![ownlab_net::S3_IP.into()]);
    }
    let Some((instance, workload, within)) = asked.labels() else {
        return Answer::NxDomain;
    };
    // The project by its name, as on the tailnet, or by its network's, which
    // is what short names are searched in.
    let project = &me.status.project;
    let mut networks = me.nets.iter().map(|a| &a.network);
    let network = networks.find(|n| within == project.as_str() || within == n.as_str());
    let (Some(network), Ok(workload)) = (network, workload.parse()) else {
        return Answer::NxDomain;
    };
    records(
        running(instances, project, &workload, instance)
            .filter_map(|i| i.nets.iter().find(|a| a.network == *network)?.ip6),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::test_instance;

    /// The model is `proofs/Ownlab/Names.lean`.
    #[test]
    fn answers_match_the_model() {
        for case in include_str!("../testdata/names.txt").split("case ").skip(1) {
            let mut instances = BTreeMap::new();
            for line in case.lines().skip(1) {
                let w: Vec<&str> = line.split(' ').collect();
                if w[0] == "instance" {
                    let mut i = test_instance(w[1], w[2], w[3], w[4] == "orphaned");
                    i.finished = w[4] == "finished";
                    if w[4] == "pending" {
                        i.status.state = InstanceState::Pending;
                    }
                    for net in &w[5..] {
                        let (network, ip6) = net.split_once('=').unwrap();
                        i.nets.push(crate::daemon::Attachment {
                            network: network.parse().unwrap(),
                            subnet: ipnet::Ipv4Net::default(),
                            tap: String::new(),
                            ip: std::net::Ipv4Addr::UNSPECIFIED,
                            gateway: std::net::Ipv4Addr::UNSPECIFIED,
                            ip6: ip6.parse().ok(),
                            mac: String::new(),
                        });
                    }
                    instances.insert(w[1].to_owned(), i);
                    continue;
                }
                let (who, name, expected) = (w[1], w[2], &w[3..]);
                let asked = internal(name);
                let got = match (who, asked) {
                    (_, None) => "elsewhere".to_owned(),
                    ("tailnet", Some(asked)) => match asked.of_project() {
                        None => "nx".into(),
                        Some((instance, p, workload)) => text(records(
                            running(&instances, &p, &workload, instance)
                                .filter_map(|i| i.nets.first()?.ip6),
                        )),
                    },
                    (me, Some(asked)) => text(answer(&instances, &instances[me], asked)),
                };
                // Addresses as Rust writes them.
                let expected = expected.iter().map(|w| {
                    let ip = w.parse().map(|ip: IpAddr| ip.to_string());
                    ip.unwrap_or_else(|_| (*w).to_owned())
                });
                let expected: Vec<_> = expected.collect();
                assert_eq!(got, expected.join(" "), "{line} in case {case}");
            }
        }
    }

    fn text(a: Answer) -> String {
        let Answer::Records(ips) = a else {
            assert!(matches!(a, Answer::NxDomain));
            return "nx".into();
        };
        let ips: Vec<_> = ips.iter().map(ToString::to_string).collect();
        ips.join(" ")
    }
}
