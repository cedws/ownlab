//! The daemon's implementations of the metadata, DNS, and S3 backends.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use ownlab_api::api::S3Credentials;
use ownlab_api::name::Name;
use ownlab_api::resource::{Access, WorkloadSpec};
use ownlab_imds::{Identity, NetworkInfo};
use ownlab_net::dns::{Answer, TYPE_AAAA};
use ownlab_s3::{Credential, Grant, Principal};

use crate::daemon::{Daemon, S3Session};
use crate::names;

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
        let Some(asked) = names::internal(name) else {
            return Answer::Refused;
        };
        let Some((instance, project, workload)) = asked.of_project() else {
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
        // AAAA records only: the tailnet routes the host's IPv6 prefix.
        let (project, workload) = to;
        let rt = self.0.rt();
        names::records(
            names::running(&rt.instances, &project, &workload, instance)
                .filter_map(|i| i.nets.first().and_then(|a| a.ip6)),
        )
    }

    /// DNS for instances.
    fn instance_answer(&self, client: Ipv4Addr, name: &str, qtype: u16) -> Answer {
        let me = {
            let rt = self.0.rt();
            let Some(me) = Daemon::instance_by_ip(&rt, client) else {
                return Answer::Refused;
            };
            if let Some(asked) = names::internal(name) {
                return names::answer(&rt.instances, me, asked);
            }
            (me.status.project.clone(), me.status.workload.clone())
        };

        // Devices on the tailnet the workload may reach, over IPv6 only.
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

    fn quota(&self, project: &str, bucket: &str) -> ownlab_s3::Quota {
        let none = ownlab_s3::Quota::default();
        let (Ok(name), Ok(bucket)) = (project.parse::<Name>(), bucket.parse::<Name>()) else {
            return none;
        };
        let Ok(p) = self.0.store.load_project(&name) else {
            return none;
        };
        let own = p.buckets.get(&bucket).and_then(|b| b.spec.quota);
        ownlab_s3::Quota {
            bucket: own.map(|q| q.as_u64()),
            project: crate::quota::for_buckets(&self.0, &name, &p),
        }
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

#[cfg(test)]
mod tests {
    use ownlab_api::api::Origin;
    use ownlab_api::resource::BucketSpec;
    use ownlab_imds::Backend as _;

    use super::*;
    use crate::daemon::Attachment;
    use crate::network::test_instance;
    use crate::store::{BucketRecord, Project, SecretRecord, WorkloadRecord};

    /// The model is `proofs/Ownlab/Metadata.lean`.
    #[tokio::test]
    async fn instances_get_what_the_model_says() {
        let now = time::OffsetDateTime::now_utc();
        let dir = tempfile::tempdir().unwrap();
        let services = Services(crate::inner::test_daemon(dir.path()));
        let d = &services.0;
        let names = |s: &str| -> Vec<String> {
            let all = s.split(',').filter(|s| *s != "none");
            all.map(ToOwned::to_owned).collect()
        };
        for case in include_str!("../testdata/metadata.txt")
            .split("case ")
            .skip(1)
        {
            let projects: [(Name, Project); 2] =
                ["shop", "blog"].map(|p| (p.parse().unwrap(), Project::default()));
            let mut projects = std::collections::BTreeMap::from(projects);
            d.rt().instances.clear();
            for line in case.lines().skip(1) {
                let l: Vec<&str> = line.split(' ').collect();
                if ["value", "workload"].contains(&l[0]) {
                    let name: Name = l[2].parse().unwrap();
                    let project = projects.get_mut(&l[1].parse::<Name>().unwrap()).unwrap();
                    if l[0] == "value" {
                        let rec = SecretRecord {
                            value: l[3].to_owned(),
                            updated_at: now,
                            origin: Origin::Cli,
                            database: None,
                        };
                        project.secrets.insert(name, rec);
                        continue;
                    }
                    let mut spec =
                        serde_json::json!({ "name": l[2], "kind": "container", "image": "i" });
                    // A secret in the environment is one that is granted.
                    let (listed, env): (Vec<_>, Vec<_>) =
                        names(l[3]).into_iter().partition(|s| s == "key");
                    spec["secrets"] = listed.into();
                    for s in env {
                        spec["env"] = serde_json::json!({ "TOKEN": { "secret": s } });
                    }
                    for grant in names(l[4]) {
                        let (bucket, access) = grant.split_once('/').unwrap();
                        let rule = format!("{} -> bucket:{bucket} ({access})\n", l[2]);
                        project.policy.source.push_str(&rule);
                    }
                    let spec = serde_json::from_value(spec).unwrap();
                    let rec = WorkloadRecord::new(spec, Origin::Cli);
                    project.workloads.insert(name, rec);
                    continue;
                }
                // Everything that is wanted has been read.
                for (name, mut want) in std::mem::take(&mut projects) {
                    for bucket in ["a", "b", "c"] {
                        let bucket: Name = bucket.parse().unwrap();
                        let spec = BucketSpec {
                            name: bucket.clone(),
                            quota: None,
                        };
                        let origin = Origin::Cli;
                        want.buckets.insert(bucket, BucketRecord { spec, origin });
                    }
                    crate::policy::derive(&mut want);
                    let have = d.store.load_project(&name).unwrap();
                    d.store.save_project(&name, &have, &want).unwrap();
                }
                match l[0] {
                    "instance" => {
                        let mut i = test_instance(l[1], l[2], l[3], l[4] == "orphaned");
                        i.finished = l[4] == "finished";
                        i.nets = names(l[5])
                            .iter()
                            .map(|ip| Attachment {
                                network: "default".parse().unwrap(),
                                subnet: ipnet::Ipv4Net::default(),
                                tap: String::new(),
                                ip: ip.parse().unwrap(),
                                gateway: Ipv4Addr::UNSPECIFIED,
                                ip6: None,
                                mac: String::new(),
                            })
                            .collect();
                        d.rt().instances.insert(l[1].to_owned(), i);
                    }
                    "secret" => {
                        let got = services.secret(l[1].parse().unwrap(), l[2]);
                        assert_eq!(got.as_deref().unwrap_or("none"), l[3], "{line} in {case}");
                    }
                    "session" => {
                        let session = S3Session {
                            access_key: "key".into(),
                            secret: String::new(),
                            token: String::new(),
                            instance: l[1].to_owned(),
                            expires: now + time::Duration::hours(l[2].parse().unwrap()),
                        };
                        d.rt().s3_sessions.insert("key".into(), session);
                        let got = ownlab_s3::Backend::credential(&services, "key");
                        let got = got.map_or("none".to_owned(), |c| {
                            let Principal::Workload {
                                project, grants, ..
                            } = c.principal
                            else {
                                panic!("{line}: the operator");
                            };
                            let grants = grants.iter().map(|g| {
                                let access = match (g.read, g.write) {
                                    (true, true) => "read-write",
                                    (true, false) => "read",
                                    _ => "write",
                                };
                                format!("{}/{access}", g.bucket)
                            });
                            let grants: Vec<_> = grants.collect();
                            let grants = if grants.is_empty() {
                                "none".into()
                            } else {
                                grants.join(",")
                            };
                            format!("{project} {grants}")
                        });
                        assert_eq!(got, l[3..].join(" "), "{line} in {case}");
                    }
                    _ => panic!("{line}"),
                }
            }
        }
    }
}
