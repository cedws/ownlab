//! The daemon's implementations of the metadata, DNS, and S3 backends.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use ownlab_api::api::S3Credentials;
use ownlab_api::name::Name;
use ownlab_api::resource::{Access, WorkloadSpec};
use ownlab_api::status::InstanceState;
use ownlab_imds::{Identity, NetworkInfo};
use ownlab_net::dns::{Answer, TYPE_AAAA};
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
    /// `<instance>.<workload>.<project>.ownlab.internal`, for workloads the
    /// client may connect to only. Everything else is refused: the node is
    /// not a general-purpose resolver.
    async fn tailnet_answer(&self, client: Ipv4Addr, name: &str) -> Answer {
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
        let Some(ts) = &self.0.tailscale else {
            return Answer::Refused;
        };
        let to = (project, workload);
        let allowed = ts.may_enter(client.into(), &to, None).await;
        if !allowed.unwrap_or_else(|e| {
            tracing::debug!(%client, "DNS: {e:#}");
            false
        }) {
            return Answer::NxDomain;
        }
        let (project, workload) = to;
        let rt = self.0.rt();
        let ips: Vec<IpAddr> = rt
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
            .filter_map(|i| i.nets.first().and_then(|a| a.ip6).map(IpAddr::V6))
            .collect();
        if ips.is_empty() {
            Answer::NxDomain
        } else {
            // AAAA records only: the tailnet routes the host's IPv6 prefix.
            Answer::Records(ips)
        }
    }

    /// DNS for instances.
    fn instance_answer(&self, client: Ipv4Addr, name: &str, qtype: u16) -> Answer {
        let Some((project, workload, _)) = self.who(client) else {
            return Answer::Refused;
        };
        let records =
            |ips: Vec<Ipv4Addr>| Answer::Records(ips.into_iter().map(IpAddr::V4).collect());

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
            let (instance, target, within) = match labels.as_slice() {
                [w, p] => (None, *w, *p),
                [i, w, p] => (Some(*i), *w, *p),
                _ => return Answer::NxDomain,
            };
            let rt = self.0.rt();
            let Some(me) = Daemon::instance_by_ip(&rt, client) else {
                return Answer::Refused;
            };
            // Only the client's own project: by its name, as on the tailnet,
            // or by its network's, which is what short names are searched in.
            let Some(network) = me
                .nets
                .iter()
                .map(|a| &a.network)
                .find(|n| within == project.as_str() || within == n.as_str())
            else {
                return Answer::NxDomain;
            };
            // Instances by their IPv6 address only (AAAA records): that
            // is how instances reach each other.
            let ips: Vec<IpAddr> = rt
                .instances
                .values()
                .filter(|i| {
                    i.live()
                        && !i.orphaned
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
                        .find(|a| a.network == *network)
                        .and_then(|a| a.ip6)
                        .map(IpAddr::V6)
                })
                .collect();
            return if ips.is_empty() {
                Answer::NxDomain
            } else {
                Answer::Records(ips)
            };
        }

        // Devices on the tailnet the workload may reach, over IPv6 only.
        let me = (project, workload);
        if let Some(ip) = self
            .0
            .tailscale
            .as_ref()
            .and_then(|ts| ts.tailnet().resolve(&me, name))
        {
            return Answer::Records(vec![ip.into()]);
        }
        let (project, workload) = me;

        // External names: only for workloads that may reach the internet.
        let Some(spec) = self.spec(&project, &workload) else {
            return Answer::Refused;
        };
        if spec.egress.is_empty() {
            return Answer::Refused;
        }
        // Without IPv6 on the host, instances reach the internet over IPv4
        // only: an IPv6 address would be tried first, and fail.
        if qtype == TYPE_AAAA
            && !self
                .0
                .ipv6_egress
                .load(std::sync::atomic::Ordering::Relaxed)
        {
            return Answer::Records(Vec::new());
        }
        Answer::Forward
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
        let now = time::OffsetDateTime::now_utc();
        // SDKs ask again and again: hand out the same session while it has
        // most of its time left.
        let recent = self
            .0
            .rt()
            .s3_sessions
            .values()
            .find(|s| s.instance == instance && s.expires - now > S3_SESSION_TTL / 2)
            .cloned();
        let session = if let Some(s) = recent {
            s
        } else {
            let random = |n| {
                ownlab_imds::random_hex(n)
                    .inspect_err(|e| tracing::error!("issuing S3 credentials: {e:#}"))
                    .ok()
            };
            let s = S3Session {
                access_key: format!("ASIA{}", random(8)?.to_uppercase()),
                secret: random(20)?,
                token: random(32)?,
                instance,
                expires: now + S3_SESSION_TTL,
            };
            let mut rt = self.0.rt();
            rt.s3_sessions.retain(|_, s| s.expires > now);
            rt.s3_sessions.insert(s.access_key.clone(), s.clone());
            s
        };
        Some(S3Credentials {
            access_key_id: session.access_key,
            secret_access_key: session.secret,
            token: Some(session.token),
            expiration: Some(session.expires),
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
            let inst = rt
                .instances
                .get(&s.instance)
                .filter(|i| i.live() && !i.orphaned)?;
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
            .all()
            .unwrap_or_default()
            .iter()
            .flat_map(|(p, proj)| {
                proj.buckets
                    .keys()
                    .map(move |b| (p.to_string(), b.to_string()))
            })
            .collect()
    }
}

impl ownlab_net::dns::Backend for Services {
    fn answer(
        &self,
        client: Ipv4Addr,
        name: String,
        qtype: u16,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Answer> + Send>> {
        let me = self.clone();
        Box::pin(async move {
            if ownlab_net::is_tailnet(client) {
                me.tailnet_answer(client, &name).await
            } else {
                me.instance_answer(client, &name, qtype)
            }
        })
    }

    fn learned(
        &self,
        client: Ipv4Addr,
        name: String,
        addrs: Vec<(IpAddr, u32)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
        let d = self.0.clone();
        Box::pin(async move {
            if let Err(e) = d.firewall.learn_egress(client, &name, &addrs).await {
                tracing::warn!("learning egress addresses: {e:#}");
            }
        })
    }
}
