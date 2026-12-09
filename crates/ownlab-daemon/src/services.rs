//! The daemon's implementations of the metadata, DNS, and S3 backends.

use std::net::Ipv4Addr;
use std::sync::Arc;

use ownlab_api::api::S3Credentials;
use ownlab_api::name::Name;
use ownlab_api::net::EgressTarget;
use ownlab_api::resource::{Access, WorkloadSpec};
use ownlab_api::status::InstanceState;
use ownlab_imds::{Identity, NetworkInfo};
use ownlab_net::dns::{Answer, TYPE_A};
use ownlab_net::firewall::Proto;
use ownlab_s3::{Credential, Grant, Principal};

use crate::daemon::{Daemon, S3Session};

const S3_SESSION_TTL: time::Duration = time::Duration::hours(1);

/// Wraps the daemon for the service traits.
#[derive(Debug, Clone)]
pub struct Services(pub Arc<Daemon>);

impl Services {
    /// (project, workload, instance name) of the live instance at `ip`.
    fn who(&self, ip: Ipv4Addr) -> Option<(Name, Name, String)> {
        let rt = self.0.rt();
        Daemon::instance_by_ip(&rt, ip).map(|i| {
            (
                i.status.project.clone(),
                i.status.workload.clone(),
                i.status.name.clone(),
            )
        })
    }

    /// DNS for tailnet clients: `<workload>.<project>.ownlab.internal` and
    /// `<instance>.<workload>.<project>.ownlab.internal`, for workloads
    /// exposed to the tailnet only. Everything else is refused: the node
    /// is not a general-purpose resolver.
    fn tailnet_answer(&self, name: &str, qtype: u16) -> Answer {
        let Some(rel) = name.strip_suffix(".ownlab.internal") else {
            return Answer::Refused;
        };
        let labels: Vec<&str> = rel.split('.').collect();
        let (instance, workload, project) = match labels.as_slice() {
            [w, p] => (None, *w, *p),
            [i, w, p] => (Some(*i), *w, *p),
            _ => return Answer::NxDomain,
        };
        let (Ok(project), Ok(workload)) = (project.parse::<Name>(), workload.parse::<Name>())
        else {
            return Answer::NxDomain;
        };
        if self
            .spec(&project, &workload)
            .is_none_or(|s| s.tailnet.is_empty())
        {
            return Answer::NxDomain;
        }
        let rt = self.0.rt();
        let ips: Vec<Ipv4Addr> = rt
            .instances
            .values()
            .filter(|i| {
                i.live()
                    && !i.orphaned
                    && i.status.project == project
                    && i.status.workload == workload
                    && instance.is_none_or(|n| n == i.status.name)
                    && matches!(
                        i.status.state,
                        InstanceState::Running | InstanceState::Starting
                    )
            })
            .filter_map(|i| i.nets.first().map(|a| a.ip))
            .collect();
        if ips.is_empty() {
            Answer::NxDomain
        } else if qtype == TYPE_A {
            Answer::Records(ips)
        } else {
            Answer::Records(Vec::new())
        }
    }

    fn spec(&self, project: &Name, workload: &Name) -> Option<WorkloadSpec> {
        let p = self.0.store.load_project(project).ok()?;
        p.workloads.get(workload).map(|w| w.spec.clone())
    }
}

fn access_str(a: Access) -> &'static str {
    match a {
        Access::Read => "read",
        Access::Write => "write",
        Access::ReadWrite => "read-write",
    }
}

impl ownlab_imds::Backend for Services {
    fn identify(&self, ip: Ipv4Addr) -> Option<Identity> {
        let (project, workload, instance) = self.who(ip)?;
        let spec = self.spec(&project, &workload)?;
        let rt = self.0.rt();
        let inst = rt.instances.get(&instance)?;
        Some(Identity {
            project: project.to_string(),
            workload: workload.to_string(),
            instance: instance.clone(),
            kind: spec.kind.to_string(),
            hostname: instance.clone(),
            image: spec.image.clone(),
            image_digest: inst.image_digest.clone(),
            networks: inst
                .nets
                .iter()
                .map(|a| NetworkInfo {
                    network: a.network.to_string(),
                    ip: a.ip,
                    gateway: a.gateway,
                })
                .collect(),
            secrets: spec.granted_secrets().map(ToString::to_string).collect(),
            buckets: spec
                .buckets
                .iter()
                .map(|g| (g.bucket.to_string(), access_str(g.access).to_owned()))
                .collect(),
        })
    }

    fn user_data(&self, ip: Ipv4Addr) -> Option<String> {
        let (project, workload, _) = self.who(ip)?;
        self.spec(&project, &workload)?.user_data
    }

    fn secret(&self, ip: Ipv4Addr, name: &str) -> Option<String> {
        let (project, workload, _) = self.who(ip)?;
        let p = self.0.store.load_project(&project).ok()?;
        let spec = &p.workloads.get(&workload)?.spec;
        let name: Name = name.parse().ok()?;
        if !spec.granted_secrets().any(|s| *s == name) {
            return None;
        }
        p.secrets.get(&name).map(|s| s.value.clone())
    }

    fn s3_credentials(&self, ip: Ipv4Addr) -> Option<S3Credentials> {
        let (_, _, instance) = self.who(ip)?;
        let random = |n| {
            ownlab_imds::random_hex(n)
                .inspect_err(|e| tracing::error!("issuing S3 credentials: {e:#}"))
                .ok()
        };
        let access_key = format!("ASIA{}", random(8)?.to_uppercase());
        let secret = random(20)?;
        let token = random(32)?;
        let expires = time::OffsetDateTime::now_utc() + S3_SESSION_TTL;
        let mut rt = self.0.rt();
        let now = time::OffsetDateTime::now_utc();
        rt.s3_sessions.retain(|_, s| s.expires > now);
        rt.s3_sessions.insert(
            access_key.clone(),
            S3Session {
                secret: secret.clone(),
                token: token.clone(),
                instance,
                expires,
            },
        );
        Some(S3Credentials {
            access_key_id: access_key,
            secret_access_key: secret,
            token: Some(token),
            expiration: Some(expires),
            endpoint: format!("http://{}", ownlab_net::S3_IP),
            region: ownlab_s3::REGION.into(),
        })
    }
}

impl ownlab_s3::Backend for Services {
    fn credential(&self, access_key: &str) -> Option<Credential> {
        if access_key == self.0.admin.access_key {
            return Some(Credential {
                secret: self.0.admin.secret_key.clone(),
                session_token: None,
                principal: Principal::Admin,
            });
        }
        let (session, project, workload, ips) = {
            let rt = self.0.rt();
            let s = rt.s3_sessions.get(access_key)?.clone();
            if s.expires <= time::OffsetDateTime::now_utc() {
                return None;
            }
            let inst = rt.instances.get(&s.instance).filter(|i| i.live())?;
            (
                s,
                inst.status.project.clone(),
                inst.status.workload.clone(),
                inst.ips().collect::<Vec<_>>(),
            )
        };
        // Grants are read from current desired state: revocation is immediate.
        let spec = self.spec(&project, &workload)?;
        let grants = spec
            .buckets
            .iter()
            .map(|g| Grant {
                bucket: g.bucket.to_string(),
                read: matches!(g.access, Access::Read | Access::ReadWrite),
                write: matches!(g.access, Access::Write | Access::ReadWrite),
            })
            .collect();
        Some(Credential {
            secret: session.secret,
            session_token: Some(session.token),
            principal: Principal::Workload {
                project: project.to_string(),
                source: ips.first().copied(),
                grants,
            },
        })
    }

    fn bucket_exists(&self, project: &str, bucket: &str) -> bool {
        let (Ok(p), Ok(b)) = (project.parse::<Name>(), bucket.parse::<Name>()) else {
            return false;
        };
        self.0
            .store
            .load_project(&p)
            .is_ok_and(|proj| proj.buckets.contains_key(&b))
    }

    fn buckets(&self) -> Vec<(String, String)> {
        self.0
            .store
            .all_buckets()
            .unwrap_or_default()
            .into_iter()
            .map(|(p, b)| (p.to_string(), b.to_string()))
            .collect()
    }
}

/// Does egress rule host `pattern` match `name`? `*.example.com` matches
/// subdomains.
fn host_matches(pattern: &str, name: &str) -> bool {
    let pattern = pattern.trim_end_matches('.').to_ascii_lowercase();
    match pattern.strip_prefix("*.") {
        Some(suffix) => name.ends_with(&format!(".{suffix}")),
        None => pattern == name,
    }
}

impl ownlab_net::dns::Backend for Services {
    fn answer(&self, client: Ipv4Addr, name: &str, qtype: u16) -> Answer {
        if ownlab_net::is_tailnet(client) {
            return self.tailnet_answer(name, qtype);
        }
        let Some((project, workload, _)) = self.who(client) else {
            return Answer::Refused;
        };
        let records =
            |ips: Vec<Ipv4Addr>| Answer::Records(if qtype == TYPE_A { ips } else { Vec::new() });

        if name == "ownlab.internal" || name.ends_with(".ownlab.internal") {
            let rel = name
                .trim_end_matches("ownlab.internal")
                .trim_end_matches('.');
            if rel == "metadata" {
                return records(vec![ownlab_net::METADATA_IP]);
            }
            if rel.split('.').next_back() == Some("s3") {
                return records(vec![ownlab_net::S3_IP]);
            }
            let labels: Vec<&str> = rel.split('.').collect();
            let (instance, target, network) = match labels.as_slice() {
                [w, n] => (None, *w, *n),
                [i, w, n] => (Some(*i), *w, *n),
                _ => return Answer::NxDomain,
            };
            let rt = self.0.rt();
            let Some(me) = Daemon::instance_by_ip(&rt, client) else {
                return Answer::Refused;
            };
            // Only networks the client itself is on.
            if !me.nets.iter().any(|a| a.network.as_str() == network) {
                return Answer::NxDomain;
            }
            let ips: Vec<Ipv4Addr> = rt
                .instances
                .values()
                .filter(|i| {
                    i.live()
                        && i.status.project == project
                        && i.status.workload.as_str() == target
                        && instance.is_none_or(|n| n == i.status.name)
                        && matches!(
                            i.status.state,
                            InstanceState::Running | InstanceState::Starting
                        )
                })
                .filter_map(|i| {
                    i.nets
                        .iter()
                        .find(|a| a.network.as_str() == network)
                        .map(|a| a.ip)
                })
                .collect();
            return if ips.is_empty() {
                Answer::NxDomain
            } else {
                records(ips)
            };
        }

        // External names: only for workloads that may reach the internet.
        let Some(spec) = self.spec(&project, &workload) else {
            return Answer::Refused;
        };
        if spec.egress.is_empty() {
            return Answer::Refused;
        }
        let learn = spec
            .egress
            .iter()
            .filter_map(|r| match &r.target {
                EgressTarget::Host(h) if host_matches(h, name) => {
                    Some((crate::network::proto(r.port.protocol), r.port.port))
                }
                _ => None,
            })
            .collect::<Vec<(Proto, u16)>>();
        Answer::Forward { learn }
    }

    fn learned(
        &self,
        client: Ipv4Addr,
        addrs: Vec<(Ipv4Addr, u32)>,
        ports: Vec<(Proto, u16)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        let d = self.0.clone();
        Box::pin(async move {
            if let Err(e) = d.firewall.learn_egress(client, &addrs, &ports).await {
                tracing::warn!("learning egress addresses: {e:#}");
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::host_matches;

    #[test]
    fn host_patterns() {
        assert!(host_matches("api.stripe.com", "api.stripe.com"));
        assert!(!host_matches("api.stripe.com", "evil.api.stripe.com"));
        assert!(host_matches(
            "*.amazonaws.com",
            "s3.eu-west-1.amazonaws.com"
        ));
        assert!(!host_matches("*.amazonaws.com", "amazonaws.com"));
    }
}
