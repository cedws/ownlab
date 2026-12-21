//! Turning desired state + running instances into firewall rules and
//! published ports.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use ownlab_api::name::Name;
use ownlab_api::net::{EgressTarget, Protocol};
use ownlab_api::status::InstanceState;
use ownlab_net::firewall::{Endpoint, Policy, Proto};

use crate::daemon::{Daemon, PublishMap, Target};
use crate::store::Project;

pub fn proto(p: Protocol) -> Proto {
    match p {
        Protocol::Tcp => Proto::Tcp,
        Protocol::Udp => Proto::Udp,
    }
}

/// Compute the policy and publish map from the current state.
pub fn compute(d: &Daemon) -> anyhow::Result<(Policy, PublishMap)> {
    let mut projects: BTreeMap<Name, Project> = BTreeMap::new();
    for p in d.store.projects()? {
        let proj = d.store.load_project(&p)?;
        projects.insert(p, proj);
    }

    let mut policy = Policy::default();
    let mut publish = PublishMap::new();
    let rt = d.rt();
    let live: Vec<_> = rt.instances.values().filter(|i| i.live()).collect();

    // A database being restored is cut off from everyone but the daemon
    // until its data is back.
    let restoring = |i: &crate::daemon::Instance| {
        let (project, workload) = (&i.status.project, &i.status.workload);
        d.dbs.in_maintenance(project, workload)
            && projects
                .get(project)
                .is_some_and(|p| p.databases.contains_key(workload))
    };

    for inst in &live {
        for a in &inst.nets {
            policy.endpoints.push(Endpoint {
                tap: a.tap.clone(),
                ip: a.ip,
                ip6: a.ip6,
            });
        }
        let Some(spec) = projects
            .get(&inst.status.project)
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

        // Reachable from the tailnet, which routes the host's IPv6 prefix.
        for port in &spec.tailnet {
            for ip in inst.nets.iter().filter_map(|a| a.ip6) {
                policy.tailnet.push((ip, proto(port.protocol), port.port));
            }
        }

        // Published ports go to the instance's first network.
        if inst.status.state == InstanceState::Running
            && let Some(first) = inst.nets.first()
        {
            for p in &spec.ports {
                if p.protocol != Protocol::Tcp {
                    continue;
                }
                let bind = p.bind.unwrap_or_else(|| d.cfg.default_bind());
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
    drop(rt);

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
    policy.endpoints.sort_by(|a, b| a.tap.cmp(&b.tap));
    policy.allow.sort();
    policy.allow.dedup();
    policy.allow_any.sort();
    policy.allow_any.dedup();
    policy.tailnet.sort();
    policy.tailnet.dedup();
    Ok((policy, publish))
}

/// Recompute and apply firewall rules and published ports.
pub async fn refresh(d: &Daemon) {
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
