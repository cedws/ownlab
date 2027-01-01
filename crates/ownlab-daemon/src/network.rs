//! Turning desired state + running instances into firewall rules and
//! published ports.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use ownlab_api::name::Name;
use ownlab_api::net::{EgressTarget, Protocol};
use ownlab_api::status::InstanceState;
use ownlab_net::firewall::{Endpoint, Policy, Proto};

use crate::daemon::{Daemon, Instance, PublishMap, Target};
use crate::store::{DatabaseRecord, Project};

pub fn proto(p: Protocol) -> Proto {
    match p {
        Protocol::Tcp => Proto::Tcp,
        Protocol::Udp => Proto::Udp,
    }
}

/// Compute the policy and publish map from the current state.
pub fn compute(d: &Daemon) -> anyhow::Result<(Policy, PublishMap)> {
    let projects = d.store.all()?;
    let (policy, mut publish) = plan(
        &projects,
        d.rt().instances.values().filter(|i| i.live()),
        |project, rec| d.dbs.in_maintenance(project, rec),
        d.cfg.default_bind(),
    );
    if d.registry.is_some() && d.cfg.registry_port() != 0 {
        publish.insert(
            (d.cfg.registry_bind(), d.cfg.registry_port()),
            Target::Registry,
        );
    }
    if d.cfg.web_setup_port() != 0 {
        publish.insert(
            (d.cfg.web_setup_bind(), d.cfg.web_setup_port()),
            Target::WebSetup,
        );
    }
    Ok((policy, publish))
}

/// What the live instances may do, and the ports published for them.
fn plan<'a>(
    projects: &BTreeMap<Name, Arc<Project>>,
    live: impl Iterator<Item = &'a Instance>,
    in_maintenance: impl Fn(&Name, &DatabaseRecord) -> bool,
    default_bind: IpAddr,
) -> (Policy, PublishMap) {
    let mut policy = Policy::default();
    let mut publish = PublishMap::new();
    let live: Vec<_> = live.collect();

    // The ports of a workload that sleeps stay, for a connection to wake it.
    for w in projects.values().flat_map(|p| p.workloads.values()) {
        if crate::sleep::idle(w).is_none() {
            continue;
        }
        for p in w.spec.ports.iter().filter(|p| p.protocol == Protocol::Tcp) {
            let key = (p.bind.unwrap_or(default_bind), p.host);
            publish.insert(key, Target::Instances(Vec::new()));
        }
    }

    // A database being restored is cut off from everyone but the daemon
    // until its data is back.
    let restoring = |i: &Instance| {
        let (project, workload) = (&i.status.project, &i.status.workload);
        projects
            .get(project)
            .and_then(|p| p.databases.get(workload))
            .is_some_and(|rec| in_maintenance(project, rec))
    };

    for inst in &live {
        for a in &inst.nets {
            policy.endpoints.push(Endpoint {
                tap: a.tap.clone(),
                ip: a.ip,
                ip6: a.ip6,
                project: inst.status.project.as_str().into(),
            });
        }
        // One whose workload was deleted gets nothing, also not what a new
        // workload of the same name may do.
        let Some(spec) = projects
            .get(&inst.status.project)
            .filter(|_| !inst.orphaned)
            .and_then(|p| p.workloads.get(&inst.status.workload))
            .map(|w| &w.spec)
        else {
            continue;
        };

        // East-west connections this instance may open.
        for flow in &spec.flows {
            for dst in live
                .iter()
                .filter(|o| o.belongs_to(&inst.status.project, &flow.to) && !restoring(o))
            {
                for a in &inst.nets {
                    // Instances reach each other over IPv6 only.
                    let Some(src) = a.ip6 else { continue };
                    if let Some(dst) = dst
                        .nets
                        .iter()
                        .find(|b| b.network == a.network)
                        .and_then(|b| b.ip6)
                    {
                        match flow.port {
                            Some(p) => policy.allow.push((src, dst, proto(p.protocol), p.port)),
                            None => policy.allow_any.push((src, dst)),
                        }
                    }
                }
            }
        }

        // Egress, over IPv4 and IPv6 (which leaves only if the host has
        // it). Hostname rules go by the instance's IPv4 address, which it
        // asks DNS from; the firewall maps IPv6 answers to its IPv6 one.
        for rule in &spec.egress {
            let (p, port) = (proto(rule.port.protocol), rule.port.port);
            for ip in inst.ips() {
                match &rule.target {
                    EgressTarget::Cidr(ipnet::IpNet::V4(net)) => {
                        for part in ownlab_net::public_part(*net) {
                            policy.egress.push((ip, part, p, port));
                        }
                    }
                    EgressTarget::Any => policy.egress_any.push((ip, p, port)),
                    EgressTarget::Host(h) => policy.hosts.push((ip, h.clone(), p, port)),
                    EgressTarget::Cidr(ipnet::IpNet::V6(_)) => {}
                }
            }
            for ip6 in inst.nets.iter().filter_map(|a| a.ip6) {
                match &rule.target {
                    EgressTarget::Cidr(ipnet::IpNet::V6(net)) => {
                        for part in ownlab_net::public_part6(*net) {
                            policy.egress6.push((ip6, part, p, port));
                        }
                    }
                    EgressTarget::Any => policy.egress_any6.push((ip6, p, port)),
                    _ => {}
                }
            }
        }

        if !spec.buckets.is_empty() {
            policy.s3_clients.extend(inst.ips());
        }

        if restoring(inst) {
            continue;
        }

        // Open to the tailnet, which routes the host's IPv6 prefix and says
        // who may connect (`crate::tailscale::grants`).
        policy
            .tailnet
            .extend(inst.nets.iter().filter_map(|a| a.ip6));

        // Published ports go to the instance's first network.
        if inst.status.state == InstanceState::Running
            && let Some(first) = inst.nets.first()
        {
            for p in &spec.ports {
                if p.protocol != Protocol::Tcp {
                    continue;
                }
                let bind = p.bind.unwrap_or(default_bind);
                let target = SocketAddr::new(IpAddr::V4(first.ip), p.guest);
                match publish
                    .entry((bind, p.host))
                    .or_insert_with(|| Target::Instances(Vec::new()))
                {
                    Target::Instances(v) => v.push(target),
                    Target::Registry | Target::WebSetup => {}
                }
            }
        }
    }
    policy.endpoints.sort_by(|a, b| a.tap.cmp(&b.tap));
    policy.allow.sort();
    policy.allow.dedup();
    policy.allow_any.sort();
    policy.allow_any.dedup();
    policy.tailnet.sort();
    policy.tailnet.dedup();
    (policy, publish)
}

/// Recompute and apply firewall rules and published ports.
pub async fn refresh(d: &Daemon) {
    // Tests leave the firewall of the machine that they run on alone.
    if cfg!(test) {
        return;
    }
    let _guard = d.net_lock.lock().await;
    match compute(d) {
        Ok((policy, publish)) => {
            if let Err(e) = d.firewall.apply(&policy).await {
                tracing::error!("applying firewall rules: {e:#}");
            }
            d.publish.send_if_modified(|cur| {
                if *cur == publish {
                    false
                } else {
                    *cur = publish;
                    true
                }
            });
        }
        Err(e) => tracing::error!("computing network policy: {e:#}"),
    }
}

/// A published port as test vectors have it: `<bind>,<host>,<guest>,<protocol>`.
#[cfg(test)]
pub fn test_port(text: &str) -> serde_json::Value {
    let words: Vec<&str> = text.split(',').collect();
    let port = |s: &str| s.parse::<u16>().unwrap();
    let mut p = serde_json::json!({
        "host": port(words[1]), "guest": port(words[2]), "protocol": words[3],
    });
    if words[0] != "-" {
        p["bind"] = words[0].into();
    }
    p
}

/// A running instance without addresses.
#[cfg(test)]
pub fn test_instance(name: &str, project: &str, workload: &str, orphaned: bool) -> Instance {
    Instance {
        status: ownlab_api::status::InstanceStatus {
            id: uuid::Uuid::nil(),
            name: name.into(),
            project: project.parse().unwrap(),
            workload: workload.parse().unwrap(),
            kind: ownlab_api::resource::WorkloadKind::Container,
            state: InstanceState::Running,
            addresses: Vec::new(),
            started_at: None,
            exit_code: None,
            restarts: 0,
        },
        slot: Some(0),
        run_id: None,
        generation: 1,
        nets: Vec::new(),
        cid: 3,
        image_digest: None,
        volumes: Vec::new(),
        trashed: Vec::new(),
        volume_disks: BTreeMap::new(),
        stop_requested: orphaned,
        orphaned,
        timed_out: false,
        stop: Arc::default(),
        finished: false,
        finished_at: None,
        console: None,
        pid: None,
        hotplug: None,
    }
}

#[cfg(test)]
mod tests {
    use ownlab_api::api::Origin;
    use serde_json::json;

    use super::*;
    use crate::daemon::Attachment;
    use crate::store::{BucketRecord, WorkloadRecord};

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    fn workload(name: &str, ports: &serde_json::Value) -> WorkloadRecord {
        let spec = json!({ "name": name, "kind": "container", "image": "x", "ports": ports });
        WorkloadRecord::new(serde_json::from_value(spec).unwrap(), Origin::Cli)
    }

    fn lines(p: &Policy) -> Vec<String> {
        let proto = |p: &Proto| match p {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        };
        let mut out = Vec::new();
        for e in &p.endpoints {
            let ip6 = e.ip6.map_or("-".into(), |a| a.to_string());
            out.push(format!("endpoint {} {} {ip6}", e.tap, e.ip));
        }
        for (a, b, p, port) in &p.allow {
            out.push(format!("allow {a} {b} {} {port}", proto(p)));
        }
        for (a, b) in &p.allow_any {
            out.push(format!("allow_any {a} {b}"));
        }
        for (a, net, p, port) in &p.egress {
            out.push(format!("egress {a} {net} {} {port}", proto(p)));
        }
        for (a, p, port) in &p.egress_any {
            out.push(format!("egress_any {a} {} {port}", proto(p)));
        }
        for (a, net, p, port) in &p.egress6 {
            out.push(format!("egress6 {a} {net} {} {port}", proto(p)));
        }
        for (a, p, port) in &p.egress_any6 {
            out.push(format!("egress_any6 {a} {} {port}", proto(p)));
        }
        for (a, host, p, port) in &p.hosts {
            out.push(format!("host {a} {host} {} {port}", proto(p)));
        }
        out.extend(p.s3_clients.iter().map(|a| format!("s3_client {a}")));
        out.extend(p.tailnet.iter().map(|a| format!("tailnet {a}")));
        out
    }

    /// Against the model in `proofs/Ownlab/Daemon.lean`.
    #[test]
    fn plans_match_the_model() {
        let vectors = include_str!("../testdata/network.txt");
        for case in vectors.split("case ").skip(1) {
            let mut projects = BTreeMap::<Name, Project>::new();
            let mut instances = Vec::new();
            let mut expected = Vec::new();
            for line in case.lines().skip(1) {
                let (what, rest) = line.split_once(' ').unwrap();
                let words: Vec<&str> = rest.split(' ').collect();
                match what {
                    "workload" => {
                        let p = projects.entry(n(words[0])).or_default();
                        p.workloads
                            .insert(n(words[1]), workload(words[1], &json!([])));
                        if words[2] != "-" {
                            let rec = DatabaseRecord {
                                spec: serde_json::from_value(json!({ "name": words[1] })).unwrap(),
                                origin: Origin::Cli,
                                restoring: (words[2] == "restoring").then(String::new),
                            };
                            p.databases.insert(n(words[1]), rec);
                        }
                    }
                    "bucket" => {
                        let spec = serde_json::from_value(json!({ "name": words[1] })).unwrap();
                        let origin = Origin::Cli;
                        let p = projects.entry(n(words[0])).or_default();
                        p.buckets.insert(n(words[1]), BucketRecord { spec, origin });
                    }
                    "rule" => {
                        let (project, rule) = rest.split_once(' ').unwrap();
                        let p = projects.entry(n(project)).or_default();
                        p.policy.source += rule;
                        p.policy.source += "\n";
                    }
                    "instance" => {
                        let orphaned = words[3] == "orphaned";
                        instances.push(test_instance(words[0], words[1], words[2], orphaned));
                    }
                    "net" => instances.last_mut().unwrap().nets.push(Attachment {
                        network: n(words[0]),
                        subnet: ipnet::Ipv4Net::default(),
                        tap: words[1].into(),
                        ip: words[2].parse().unwrap(),
                        gateway: std::net::Ipv4Addr::UNSPECIFIED,
                        ip6: words[3].parse().ok(),
                        mac: String::new(),
                    }),
                    _ => {
                        // IPv6 addresses as Rust writes them.
                        let words = words.iter().map(|w| {
                            let net = w.parse::<ipnet::Ipv6Net>().map(|n| n.to_string());
                            net.or_else(|_| w.parse::<std::net::Ipv6Addr>().map(|a| a.to_string()))
                                .unwrap_or_else(|_| (*w).to_owned())
                        });
                        let words: Vec<String> = words.collect();
                        expected.push(format!("{what} {}", words.join(" ")));
                    }
                }
            }
            let projects = projects.into_iter().map(|(name, mut p)| {
                crate::policy::derive(&mut p);
                (name, Arc::new(p))
            });
            let projects = projects.collect();
            let (policy, _) = plan(
                &projects,
                instances.iter(),
                |_, rec| rec.restoring.is_some(),
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            );
            // The model says nothing of the order, or of repeats.
            let mut got = lines(&policy);
            for l in [&mut got, &mut expected] {
                l.sort();
                l.dedup();
            }
            assert_eq!(got, expected, "case {case}");
        }
    }

    /// The model is `proofs/Ownlab/Published.lean`.
    #[test]
    fn published_ports_match_the_model() {
        for case in include_str!("../testdata/published.txt")
            .split("case ")
            .skip(1)
        {
            let mut projects = BTreeMap::<Name, Project>::new();
            let mut default_bind = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
            let mut instances = Vec::new();
            let mut expected = PublishMap::new();
            for line in case.lines().skip(1) {
                let words: Vec<&str> = line.split(' ').collect();
                match words[0] {
                    "host" => default_bind = words[1].parse().unwrap(),
                    "workload" => {
                        let ports: Vec<_> = words[3..].iter().map(|p| test_port(p)).collect();
                        let record = workload(words[2], &ports.into());
                        let p = projects.entry(n(words[1])).or_default();
                        p.workloads.insert(n(words[2]), record);
                    }
                    "idle" => {
                        let p = projects.get_mut(&n(words[1])).unwrap();
                        let w = p.workloads.get_mut(&n(words[2])).unwrap();
                        w.spec.idle = Some("10m".parse().unwrap());
                    }
                    "instance" => {
                        let is = |flag| words[5..].contains(&flag);
                        let mut i = test_instance(words[1], words[2], words[3], is("orphaned"));
                        if !is("running") {
                            i.status.state = InstanceState::Pending;
                        }
                        if words[4] != "-" {
                            i.nets.push(Attachment {
                                network: n("default"),
                                subnet: ipnet::Ipv4Net::default(),
                                tap: "olt1".into(),
                                ip: words[4].parse().unwrap(),
                                gateway: std::net::Ipv4Addr::UNSPECIFIED,
                                ip6: None,
                                mac: String::new(),
                            });
                        }
                        if is("restoring") {
                            let spec = json!({ "name": words[3] });
                            let rec = DatabaseRecord {
                                spec: serde_json::from_value(spec).unwrap(),
                                origin: Origin::Cli,
                                restoring: Some(String::new()),
                            };
                            let p = projects.entry(n(words[2])).or_default();
                            p.databases.insert(n(words[3]), rec);
                        }
                        instances.push(i);
                    }
                    "publish" => {
                        let key = (words[1].parse().unwrap(), words[2].parse().unwrap());
                        let to = words[3..].iter().map(|s| s.parse().unwrap()).collect();
                        expected.insert(key, Target::Instances(to));
                    }
                    "check" | "problem" => {}
                    other => panic!("{other}"),
                }
            }
            let projects = projects.into_iter().map(|(name, p)| (name, Arc::new(p)));
            let (_, published) = plan(
                &projects.collect(),
                instances.iter(),
                |_, rec| rec.restoring.is_some(),
                default_bind,
            );
            assert_eq!(published, expected, "case {case}");
        }
    }

    /// Nothing published for a workload goes to an instance of a deleted one
    /// of the same name.
    #[test]
    fn orphans_get_no_connections() {
        let mut project = Project::default();
        let web = workload("web", &json!([{ "host": 8080, "guest": 80 }]));
        project.workloads.insert(n("web"), web);
        let projects = BTreeMap::from([(n("p"), Arc::new(project))]);
        let published = |orphaned| {
            let mut i = test_instance("web-1", "p", "web", orphaned);
            i.nets.push(Attachment {
                network: n("default"),
                subnet: ipnet::Ipv4Net::default(),
                tap: "olt1".into(),
                ip: [10, 80, 0, 2].into(),
                gateway: [10, 80, 0, 1].into(),
                ip6: None,
                mac: String::new(),
            });
            let bind = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
            plan(&projects, [&i].into_iter(), |_, _| false, bind)
                .1
                .len()
        };
        assert_eq!(published(false), 1);
        assert_eq!(published(true), 0);
    }
}
