//! The declarative `ownlab.toml` manifest.
//!
//! A manifest describes the complete desired state of one project. `ownlab
//! apply` sends it to the daemon, which diffs it against the store and
//! reconciles. Validation here is purely structural and referential (names
//! exist, rules are consistent). Checks that need host state, such as image
//! availability or subnet overlaps, happen in the daemon.

use std::collections::{BTreeMap, BTreeSet};

use bytesize::ByteSize;
use serde::{Deserialize, Serialize};

use crate::error::{Error, ValidationError};
use crate::name::Name;
use crate::net::{EgressTarget, Protocol};
use crate::resource::{
    BucketSpec, ConcurrencyPolicy, NetworkSpec, SecretSpec, ServiceSpec, VolumeSpec, WorkloadKind,
    WorkloadSpec,
};

/// Smallest amount of memory a workload may request.
pub const MIN_MEMORY: ByteSize = ByteSize::mib(64);
/// Smallest accepted volume (it gets an ext4 filesystem).
pub const MIN_VOLUME: ByteSize = ByteSize::mib(16);
/// Largest accepted `user_data`, in bytes.
pub const MAX_USER_DATA: usize = 64 * 1024;
/// Longest path a Unix socket can be bound or connected to (`sun_path`
/// holds 108 bytes, including the terminating NUL).
pub const MAX_SOCKET_PATH: usize = 107;

/// A parsed `ownlab.toml`.
///
/// Field names are singular so that TOML arrays of tables read naturally:
/// `[[workload]]`, `[[network]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(default = "default_project")]
    pub project: Name,
    #[serde(default, rename = "network", skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<NetworkSpec>,
    #[serde(default, rename = "volume", skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeSpec>,
    #[serde(default, rename = "bucket", skip_serializing_if = "Vec::is_empty")]
    pub buckets: Vec<BucketSpec>,
    #[serde(default, rename = "secret", skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretSpec>,
    #[serde(default, rename = "workload", skip_serializing_if = "Vec::is_empty")]
    pub workloads: Vec<WorkloadSpec>,
}

fn default_project() -> Name {
    "default".parse().expect("`default` is a valid name")
}

impl Manifest {
    /// A manifest for `project` with no resources.
    pub fn empty(project: Name) -> Self {
        Self {
            project,
            networks: Vec::new(),
            volumes: Vec::new(),
            buckets: Vec::new(),
            secrets: Vec::new(),
            workloads: Vec::new(),
        }
    }

    /// Parse and validate a manifest.
    pub fn from_toml(s: &str) -> Result<Self, Error> {
        let manifest: Self = toml::from_str(s)?;
        let mut errs = manifest.check_secret_sources().err().unwrap_or_default();
        errs.extend(manifest.validate().err().unwrap_or_default());
        if !errs.is_empty() {
            return Err(Error::Invalid(errs));
        }
        Ok(manifest)
    }

    /// Serialize back to TOML (used by `ownlab export`).
    pub fn to_toml(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    /// Check that no secret names two value sources. A secret with none
    /// keeps the value the daemon already has (as `ownlab export` writes
    /// it). Only meaningful client-side: the daemon stores values, not
    /// sources.
    pub fn check_secret_sources(&self) -> Result<(), Vec<ValidationError>> {
        let errs: Vec<_> = self
            .secrets
            .iter()
            .filter(|s| s.from_env.is_some() && s.from_file.is_some())
            .map(|s| {
                ValidationError::new(
                    format!("secret[{}]", s.name),
                    "set at most one of `from_env` and `from_file`",
                )
            })
            .collect();
        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }

    /// Check names, references, and per-kind constraints. Returns every
    /// problem found rather than stopping at the first.
    pub fn validate(&self) -> Result<(), Vec<ValidationError>> {
        let mut errs = Vec::new();

        let networks = unique(&mut errs, "network", self.networks.iter().map(|n| &n.name));
        let volumes = unique(&mut errs, "volume", self.volumes.iter().map(|v| &v.name));
        let buckets = unique(&mut errs, "bucket", self.buckets.iter().map(|b| &b.name));
        let secrets = unique(&mut errs, "secret", self.secrets.iter().map(|s| &s.name));
        unique(
            &mut errs,
            "workload",
            self.workloads.iter().map(|w| &w.name),
        );

        for v in &self.volumes {
            if v.size < MIN_VOLUME {
                errs.push(ValidationError::new(
                    format!("volume[{}].size", v.name),
                    format!("must be at least {MIN_VOLUME}"),
                ));
            }
        }

        let workloads: BTreeMap<&Name, &WorkloadSpec> =
            self.workloads.iter().map(|w| (&w.name, w)).collect();
        let mut volume_users: BTreeMap<&Name, &Name> = BTreeMap::new();
        let mut host_ports = BTreeMap::new();
        let mut services: BTreeMap<&Name, &Name> = BTreeMap::new();

        for w in &self.workloads {
            let at = |field: &str| format!("workload[{}].{field}", w.name);
            let mut err =
                |field: &str, msg: String| errs.push(ValidationError::new(at(field), msg));

            check_workload_fields(w, &mut err);

            // References.
            for (i, n) in w.networks.iter().enumerate() {
                if !networks.contains(n) {
                    err(&format!("networks[{i}]"), format!("unknown network `{n}`"));
                }
            }
            for (i, m) in w.mounts.iter().enumerate() {
                if !volumes.contains(&m.volume) {
                    err(
                        &format!("mounts[{i}]"),
                        format!("unknown volume `{}`", m.volume),
                    );
                } else if let Some(other) = volume_users.insert(&m.volume, &w.name)
                    && other != &w.name
                {
                    err(
                        &format!("mounts[{i}]"),
                        format!(
                            "volume `{}` is already mounted by workload `{other}`",
                            m.volume
                        ),
                    );
                }
            }
            for (i, g) in w.buckets.iter().enumerate() {
                if !buckets.contains(&g.bucket) {
                    err(
                        &format!("buckets[{i}]"),
                        format!("unknown bucket `{}`", g.bucket),
                    );
                }
            }
            for s in w.granted_secrets() {
                if !secrets.contains(s) {
                    err("secrets", format!("unknown secret `{s}`"));
                }
            }
            for (i, p) in w.ports.iter().enumerate() {
                if let Some(other) = host_ports.insert((p.host, p.protocol), &w.name) {
                    let msg = if other == &w.name {
                        format!("host port {}/{} is listed twice", p.host, p.protocol)
                    } else {
                        format!(
                            "host port {}/{} is published by both `{other}` and `{}`",
                            p.host, p.protocol, w.name
                        )
                    };
                    err(&format!("ports[{i}]"), msg);
                }
            }
            if let Some(svc) = &w.service
                && let Some(other) = services.insert(&svc.name, &w.name)
            {
                err(
                    "service.name",
                    format!("service `{}` is also served by `{other}`", svc.name),
                );
            }
            for (i, rule) in w.allow.iter().enumerate() {
                let field = format!("allow[{i}].to");
                if rule.to == w.name {
                    err(
                        &field,
                        "a workload does not need a rule to reach itself".into(),
                    );
                    continue;
                }
                match workloads.get(&rule.to) {
                    None => err(&field, format!("unknown workload `{}`", rule.to)),
                    Some(target) if !target.networks.iter().any(|n| w.networks.contains(n)) => err(
                        &field,
                        format!("`{}` and `{}` share no network", w.name, rule.to),
                    ),
                    Some(_) => {}
                }
            }
        }

        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

fn check_service(svc: &ServiceSpec, err: &mut impl FnMut(&str, String)) {
    if svc.endpoints.is_empty() {
        err(
            "service.endpoints",
            "needs at least one endpoint, e.g. \"https:443:8080\"".into(),
        );
    }
    let mut ports = BTreeSet::new();
    for (i, e) in svc.endpoints.iter().enumerate() {
        if !ports.insert(e.port) {
            err(
                &format!("service.endpoints[{i}]"),
                format!("port {} is listed twice", e.port),
            );
        }
    }
    for (i, cap) in svc.app_caps.iter().enumerate() {
        if !crate::net::is_app_capability(cap) {
            err(
                &format!("service.app_caps[{i}]"),
                format!("`{cap}` is not an app capability name, e.g. example.com/cap/grafana"),
            );
        }
    }
    if !svc.app_caps.is_empty() && !svc.endpoints.iter().any(|e| e.mode.is_http()) {
        err(
            "service.app_caps",
            "only HTTP and HTTPS endpoints pass app capabilities on".into(),
        );
    }
}

/// Whether `image` can name a VM disk image: an `http(s)` URL, or an
/// absolute path on the daemon's host.
pub fn is_vm_image_source(image: &str) -> bool {
    image.starts_with("http://") || image.starts_with("https://") || image.starts_with('/')
}

/// Checks on a single workload that don't involve other resources.
fn check_workload_fields(w: &WorkloadSpec, err: &mut impl FnMut(&str, String)) {
    if w.cpus == 0 {
        err("cpus", "must be at least 1".into());
    }
    if w.memory < MIN_MEMORY {
        err("memory", format!("must be at least {MIN_MEMORY}"));
    }
    if w.replicas == 0 {
        err(
            "replicas",
            "must be at least 1 (delete the workload to stop it)".into(),
        );
    }

    for (i, p) in w.ports.iter().enumerate() {
        if p.protocol != Protocol::Tcp {
            err(
                &format!("ports[{i}]"),
                format!("{}: only TCP ports can be published", p.host),
            );
        }
    }
    for (i, rule) in w.egress.iter().enumerate() {
        if matches!(rule.target, EgressTarget::Cidr(ipnet::IpNet::V6(_))) {
            err(
                &format!("egress[{i}]"),
                format!("`{rule}`: instances only have IPv4 addresses, so IPv6 rules never match"),
            );
        }
    }

    if let Some(svc) = &w.service {
        check_service(svc, &mut *err);
    }

    let mut socket_names = std::collections::BTreeSet::new();
    for s in &w.sockets {
        if !socket_names.insert(&s.name) {
            err("sockets", format!("`{}` is listed twice", s.name));
        }
        if !s.path.starts_with('/') {
            err("sockets", format!("`{}`: path must be absolute", s.name));
        }
        if s.path.contains('\0') {
            err("sockets", format!("`{}`: path contains a NUL byte", s.name));
        }
        if s.path.len() > MAX_SOCKET_PATH {
            err(
                "sockets",
                format!(
                    "`{}`: path is longer than {MAX_SOCKET_PATH} bytes (the Unix socket limit)",
                    s.name
                ),
            );
        }
    }
    if !w.sockets.is_empty() && w.replicas > 1 {
        err(
            "sockets",
            "need replicas = 1 (each socket leads to one instance)".into(),
        );
    }

    if let Some(ud) = &w.user_data
        && ud.len() > MAX_USER_DATA
    {
        err(
            "user_data",
            format!("is {} bytes; the limit is {MAX_USER_DATA}", ud.len()),
        );
    }

    // Per-kind fields.
    match w.kind {
        WorkloadKind::Container => {
            for (set, field) in [
                (w.disk.is_some(), "disk"),
                (!w.ssh_keys.is_empty(), "ssh_keys"),
            ] {
                if set {
                    err(field, "only valid for kind = \"vm\"".into());
                }
            }
        }
        WorkloadKind::Vm => {
            if !is_vm_image_source(&w.image) {
                err(
                    "image",
                    format!(
                        "`{}` is neither an http(s) URL nor an absolute path; a VM boots a \
                         cloud disk image (raw or qcow2), not a container image",
                        w.image
                    ),
                );
            }
            for (set, field) in [
                (w.entrypoint.is_some(), "entrypoint"),
                (w.command.is_some(), "command"),
                (w.nested_containers, "nested_containers"),
                (!w.sockets.is_empty(), "sockets"),
                // A VM runs a whole OS: setting up its environment is up to
                // its user-data.
                (!w.env.is_empty(), "env"),
            ] {
                if set {
                    err(field, "only valid for kind = \"container\"".into());
                }
            }
        }
    }

    // Scheduling.
    if w.is_job() && w.replicas != 1 {
        err(
            "replicas",
            "scheduled workloads run a single instance".into(),
        );
    }
    if !w.is_job() {
        for (set, field) in [
            (w.timezone.is_some(), "timezone"),
            (w.timeout.is_some(), "timeout"),
            (w.history.is_some(), "history"),
        ] {
            if set {
                err(field, "only valid together with `schedule`".into());
            }
        }
    }
    for (i, m) in w.mounts.iter().enumerate() {
        if !m.path.starts_with('/') {
            err(
                &format!("mounts[{i}].path"),
                "must be an absolute path".into(),
            );
        }
    }
    if !w.mounts.is_empty() && w.replicas > 1 {
        err(
            "mounts",
            "a volume can only be attached to one instance; use replicas = 1".into(),
        );
    }
    if !w.mounts.is_empty() && w.is_job() && w.concurrency == ConcurrencyPolicy::Allow {
        err(
            "mounts",
            "overlapping runs can't share a volume; use concurrency = \"forbid\" or \"replace\""
                .into(),
        );
    }
    for (set_to_zero, field) in [
        (
            w.limits.disk_bandwidth.is_some_and(|b| b.as_u64() == 0),
            "limits.disk_bandwidth",
        ),
        (w.limits.disk_iops == Some(0), "limits.disk_iops"),
        (
            w.limits.network_bandwidth.is_some_and(|b| b.as_u64() == 0),
            "limits.network_bandwidth",
        ),
    ] {
        if set_to_zero {
            err(
                field,
                "must be greater than zero (omit it for no limit)".into(),
            );
        }
    }
    if !w.ports.is_empty() && w.replicas > 1 {
        err(
            "ports",
            "published ports need replicas = 1 (no load balancer yet)".into(),
        );
    }
}

/// Record duplicate names as errors and return the set of names seen.
fn unique<'a>(
    errs: &mut Vec<ValidationError>,
    kind: &str,
    names: impl Iterator<Item = &'a Name>,
) -> BTreeSet<&'a Name> {
    let mut seen = BTreeSet::new();
    for n in names {
        if !seen.insert(n) {
            errs.push(ValidationError::new(
                format!("{kind}[{n}]"),
                format!("duplicate {kind} name"),
            ));
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resource::{Access, EnvValue, Limits};

    const EXAMPLE: &str = include_str!("../../../examples/ownlab.toml");

    #[test]
    fn example_manifest_is_valid() {
        let m = Manifest::from_toml(EXAMPLE).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.project.as_str(), "shop");
        assert_eq!(m.workloads.len(), 3);

        let api = m
            .workloads
            .iter()
            .find(|w| w.name.as_str() == "api")
            .unwrap();
        assert_eq!(api.replicas, 1);
        assert_eq!(api.buckets[0].access, Access::ReadWrite);
        assert!(matches!(&api.egress[0].target, EgressTarget::Host(h) if h == "api.stripe.com"));
        assert_eq!(api.allow[0].port.port, 5432);

        let db = m
            .workloads
            .iter()
            .find(|w| w.name.as_str() == "db")
            .unwrap();
        assert!(matches!(
            db.env["POSTGRES_PASSWORD"],
            EnvValue::Secret { .. }
        ));

        let job = m.workloads.iter().find(|w| w.is_job()).unwrap();
        assert_eq!(job.concurrency, ConcurrencyPolicy::Forbid);
    }

    #[test]
    fn example_round_trips_through_export() {
        let m = Manifest::from_toml(EXAMPLE).unwrap();
        let again = Manifest::from_toml(&m.to_toml().unwrap()).unwrap();
        assert_eq!(m, again);
    }

    #[test]
    fn secret_sources() {
        // `ownlab export` writes secrets without a source: apply keeps the
        // daemon's value.
        let m = Manifest::from_toml("[[secret]]\nname = \"s\"\n").unwrap();
        assert!(m.secrets[0].from_env.is_none() && m.secrets[0].from_file.is_none());

        let both = "[[secret]]\nname = \"s\"\nfrom_env = \"S\"\nfrom_file = \"s.txt\"\n";
        let Err(Error::Invalid(errs)) = Manifest::from_toml(both) else {
            panic!("two sources accepted");
        };
        assert_eq!(errs[0].path, "secret[s]");
    }

    #[test]
    fn reports_bad_references() {
        let src = r#"
            [[network]]
            name = "a"
            [[network]]
            name = "b"

            [[workload]]
            name = "x"
            kind = "container"
            image = "alpine"
            networks = ["a", "nope"]
            disk = "10GiB"
            allow = [{ to = "y", port = "80" }, { to = "ghost", port = "80" }]

            [[workload]]
            name = "y"
            kind = "container"
            image = "alpine"
            networks = ["b"]
        "#;
        let Err(Error::Invalid(errs)) = Manifest::from_toml(src) else {
            panic!("expected validation errors");
        };
        let paths: Vec<_> = errs.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"workload[x].networks[1]"), "{paths:?}");
        assert!(paths.contains(&"workload[x].disk"), "{paths:?}");
        assert!(paths.contains(&"workload[x].allow[0].to"), "{paths:?}");
        assert!(paths.contains(&"workload[x].allow[1].to"), "{paths:?}");
    }

    #[test]
    fn jobs_sharing_a_volume_cannot_overlap() {
        let src = |concurrency: &str| {
            format!(
                r#"
                [[volume]]
                name = "data"
                size = "1GiB"

                [[workload]]
                name = "backup"
                kind = "container"
                image = "alpine"
                schedule = "0 3 * * *"
                concurrency = "{concurrency}"
                mounts = [{{ volume = "data", path = "/data" }}]
                "#
            )
        };
        let Err(Error::Invalid(errs)) = Manifest::from_toml(&src("allow")) else {
            panic!("expected validation errors");
        };
        assert_eq!(errs[0].path, "workload[backup].mounts", "{errs:?}");
        for ok in ["forbid", "replace"] {
            Manifest::from_toml(&src(ok)).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
    }

    #[test]
    fn limits() {
        let src = |limits: &str| {
            format!(
                r#"
                [[workload]]
                name = "api"
                kind = "container"
                image = "alpine"
                limits = {{ {limits} }}
                "#
            )
        };
        let m = Manifest::from_toml(&src(
            r#"disk_bandwidth = "50MiB", disk_iops = 1000, network_bandwidth = "10MiB""#,
        ))
        .unwrap();
        let l = m.workloads[0].limits;
        assert_eq!(l.disk_bandwidth, Some(ByteSize::mib(50)));
        assert_eq!(l.disk_iops, Some(1000));
        assert_eq!(l.network_bandwidth, Some(ByteSize::mib(10)));
        assert_eq!(Manifest::from_toml(&m.to_toml().unwrap()).unwrap(), m);

        let Err(Error::Invalid(errs)) = Manifest::from_toml(&src("disk_iops = 0")) else {
            panic!("expected validation errors");
        };
        assert_eq!(errs[0].path, "workload[api].limits.disk_iops");
        assert!(Manifest::from_toml(&src("cpu = 1")).is_err());
    }

    #[test]
    fn size_changes_are_told_apart() {
        let m = Manifest::from_toml(EXAMPLE).unwrap();
        let w = &m.workloads[0];
        let bigger = WorkloadSpec {
            cpus: w.cpus + 1,
            memory: ByteSize(w.memory.as_u64() * 2),
            egress: Vec::new(),
            ..w.clone()
        };
        assert!(!w.same_runtime(&bigger));
        assert!(w.same_except_size(&bigger));
        let other_image = WorkloadSpec {
            image: "other".into(),
            ..bigger
        };
        assert!(!w.same_except_size(&other_image));
        let limited = WorkloadSpec {
            limits: Limits {
                disk_iops: Some(5),
                ..Limits::default()
            },
            ..w.clone()
        };
        assert!(!w.same_except_size(&limited));
        // Scaling keeps the running replicas.
        let scaled = WorkloadSpec {
            replicas: w.replicas + 2,
            ..w.clone()
        };
        assert!(w.same_runtime(&scaled));
    }

    #[test]
    fn nested_containers_and_sockets() {
        let src = |extra: &str| {
            format!(
                r#"
                [[workload]]
                name = "docker"
                kind = "container"
                image = "docker:dind"
                nested_containers = true
                {extra}
                [[workload.sockets]]
                name = "docker"
                path = "/var/run/docker.sock"
                "#
            )
        };
        let m = Manifest::from_toml(&src("")).unwrap();
        let w = &m.workloads[0];
        assert!(w.nested_containers);
        assert_eq!(w.sockets[0].path, "/var/run/docker.sock");
        assert_eq!(Manifest::from_toml(&m.to_toml().unwrap()).unwrap(), m);

        let Err(Error::Invalid(errs)) = Manifest::from_toml(&src("replicas = 2")) else {
            panic!("expected validation errors");
        };
        assert_eq!(errs[0].path, "workload[docker].sockets");

        let relative = src("").replace("/var/run/docker.sock", "docker.sock");
        assert!(Manifest::from_toml(&relative).is_err());
        let long = src("").replace("/var/run/docker.sock", &format!("/{}", "a".repeat(107)));
        assert!(Manifest::from_toml(&long).is_err());
        let vm = src("").replace("kind = \"container\"", "kind = \"vm\"");
        assert!(Manifest::from_toml(&vm).is_err());
    }

    #[test]
    fn vm_images_are_urls_or_absolute_paths() {
        let vm = |image: &str| {
            format!("[[workload]]\nname = \"box\"\nkind = \"vm\"\nimage = \"{image}\"")
        };
        for ok in [
            "https://example.com/a.img",
            "http://example.com/a.img",
            "/images/a.img",
        ] {
            Manifest::from_toml(&vm(ok)).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in ["alpine", "a.img", "./a.img", ""] {
            let Err(Error::Invalid(errs)) = Manifest::from_toml(&vm(bad)) else {
                panic!("`{bad}` accepted");
            };
            assert_eq!(errs[0].path, "workload[box].image", "{errs:?}");
        }
    }

    #[test]
    fn tailscale_services() {
        let src = |name: &str, svc: &str| {
            format!(
                "[[workload]]\nname = \"{name}\"\nkind = \"container\"\nimage = \"x\"\n\
                 [workload.service]\n{svc}\n"
            )
        };
        let ok = src(
            "grafana",
            "name = \"grafana\"\nendpoints = [\"https:443:3000\", \"tcp:22\"]\n\
             app_caps = [\"example.com/cap/grafana\"]",
        );
        let m = Manifest::from_toml(&ok).unwrap();
        let svc = m.workloads[0].service.as_ref().unwrap();
        assert_eq!(svc.name.as_str(), "grafana");
        assert_eq!(svc.endpoints[0].target, 3000);
        assert_eq!(Manifest::from_toml(&m.to_toml().unwrap()).unwrap(), m);

        let errs = |svc: &str| {
            let Err(Error::Invalid(errs)) = Manifest::from_toml(&src("a", svc)) else {
                panic!("`{svc}` accepted");
            };
            errs.into_iter().map(|e| e.path).collect::<Vec<_>>()
        };
        assert_eq!(
            errs("name = \"a\"\nendpoints = []"),
            ["workload[a].service.endpoints"]
        );
        assert_eq!(
            errs("name = \"a\"\nendpoints = [\"tcp:22\", \"http:22:80\"]"),
            ["workload[a].service.endpoints[1]"]
        );
        assert_eq!(
            errs("name = \"a\"\nendpoints = [\"tcp:22\"]\napp_caps = [\"example.com/cap/x\"]"),
            ["workload[a].service.app_caps"]
        );
        assert_eq!(
            errs("name = \"a\"\nendpoints = [\"http:80\"]\napp_caps = [\"nope\"]"),
            ["workload[a].service.app_caps[0]"]
        );

        // One Service, one workload.
        let twice = format!(
            "{}{}",
            src("a", "name = \"web\"\nendpoints = [\"http:80\"]"),
            src("b", "name = \"web\"\nendpoints = [\"http:80\"]")
        );
        let Err(Error::Invalid(errs)) = Manifest::from_toml(&twice) else {
            panic!("a Service served twice was accepted");
        };
        assert_eq!(errs[0].path, "workload[b].service.name");

        // Changing the Service doesn't restart instances.
        let mut other = m.workloads[0].clone();
        other.service = None;
        assert!(m.workloads[0].same_runtime(&other));
    }

    #[test]
    fn rejects_unknown_fields() {
        assert!(matches!(
            Manifest::from_toml(
                "[[workload]]\nname=\"a\"\nkind=\"vm\"\nimage=\"x\"\ncolour=\"red\""
            ),
            Err(Error::Toml(_))
        ));
    }
}
