//! The declarative `ownlab.toml` manifest.
//!
//! A manifest describes the complete desired state of one project. `ownlab
//! apply` sends it to the daemon, which diffs it against the store and
//! reconciles. Validation here is purely structural and referential (names
//! exist, rules are consistent). Checks that need host state, such as image
//! availability or subnet overlaps, happen in the daemon.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use bytesize::ByteSize;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{Error, ValidationError};
use crate::name::Name;
use crate::net::Protocol;
use crate::policy::Policy;
use crate::resource::{
    BucketSpec, ConcurrencyPolicy, DATABASE_RESERVED_ENV, DatabaseSpec, Duration, EnvValue,
    SecretSpec, ServiceSpec, SettingValue, VolumeSpec, WorkloadKind, WorkloadSpec, is_setting_name,
    is_sql_identifier,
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
/// `[[workload]]`, `[[bucket]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(default = "default_project")]
    pub project: Name,
    /// Who may talk to whom ([`crate::policy`]). Empty: nothing may.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy: String,
    #[serde(default, rename = "volume", skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeSpec>,
    #[serde(default, rename = "bucket", skip_serializing_if = "Vec::is_empty")]
    pub buckets: Vec<BucketSpec>,
    #[serde(default, rename = "secret", skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<SecretSpec>,
    #[serde(default, rename = "workload", skip_serializing_if = "Vec::is_empty")]
    pub workloads: Vec<WorkloadSpec>,
    #[serde(default, rename = "database", skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<DatabaseSpec>,
}

fn default_project() -> Name {
    "default".parse().expect("`default` is a valid name")
}

impl Manifest {
    /// A manifest for `project` with no resources.
    pub fn empty(project: Name) -> Self {
        Self {
            project,
            policy: String::new(),
            volumes: Vec::new(),
            buckets: Vec::new(),
            secrets: Vec::new(),
            workloads: Vec::new(),
            databases: Vec::new(),
        }
    }

    /// Parse and validate a manifest.
    pub fn from_toml(s: &str) -> Result<Self, Error> {
        let manifest: Self = toml::from_str(s).map_err(legacy_hint)?;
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

        let volumes = unique(&mut errs, "volume", self.volumes.iter().map(|v| &v.name));
        let buckets = unique(&mut errs, "bucket", self.buckets.iter().map(|b| &b.name));
        let mut secrets = unique(&mut errs, "secret", self.secrets.iter().map(|s| &s.name));
        let workload_names = unique(
            &mut errs,
            "workload",
            self.workloads.iter().map(|w| &w.name),
        );
        unique(
            &mut errs,
            "database",
            self.databases.iter().map(|d| &d.name),
        );
        // A database's secrets can be used like any other.
        let db_secrets: Vec<(Name, &Name)> = self
            .databases
            .iter()
            .flat_map(|d| d.secrets().map(move |s| (s, &d.name)))
            .collect();
        for (s, db) in &db_secrets {
            if secrets.contains(s) {
                errs.push(ValidationError::new(
                    format!("secret[{s}]"),
                    format!("database `{db}` owns a secret of this name; rename one of them"),
                ));
            }
        }
        secrets.extend(db_secrets.iter().map(|(s, _)| s));
        for db in &self.databases {
            check_database(db, &volumes, &workload_names, &secrets, &mut errs);
        }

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
        // Who mounts each volume, and whether only to read.
        let mut volume_users: BTreeMap<&Name, (&Name, bool)> = BTreeMap::new();
        let mut host_ports: BTreeMap<_, &Name> = BTreeMap::new();
        let mut services: BTreeMap<&Name, &Name> = BTreeMap::new();

        for w in &self.workloads {
            let at = |field: &str| format!("workload[{}].{field}", w.name);
            let mut err =
                |field: &str, msg: String| errs.push(ValidationError::new(at(field), msg));

            check_workload_fields(w, &mut err);

            // References.
            for (i, m) in w.mounts.iter().enumerate() {
                if !volumes.contains(&m.volume) {
                    err(
                        &format!("mounts[{i}]"),
                        format!("unknown volume `{}`", m.volume),
                    );
                    continue;
                }
                match volume_users.entry(&m.volume) {
                    Entry::Vacant(e) => {
                        e.insert((&w.name, m.read_only));
                    }
                    Entry::Occupied(e) => {
                        let (other, read_only) = *e.get();
                        if other != &w.name {
                            err(
                                &format!("mounts[{i}]"),
                                format!(
                                    "volume `{}` is already mounted by workload `{other}`",
                                    m.volume
                                ),
                            );
                        } else if !(read_only && m.read_only) {
                            // Each mount is a disk: two that write to one
                            // filesystem break it.
                            err(
                                &format!("mounts[{i}]"),
                                format!(
                                    "volume `{}` is mounted twice; that needs every mount of \
                                     it to be read-only",
                                    m.volume
                                ),
                            );
                        }
                    }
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
        }

        // The policy, and the names it uses.
        let endpoints: BTreeSet<&Name> = workloads
            .keys()
            .copied()
            .chain(self.databases.iter().map(|d| &d.name))
            .collect();
        let (policy, mut problems) = Policy::parse(&self.policy);
        problems.extend(policy.check(&endpoints, &buckets));
        problems.sort_by_key(|e| e.line);
        errs.extend(problems.into_iter().map(ValidationError::from));

        // Connections between instances don't pass through ownlab: they
        // wouldn't wake a workload, nor keep it awake.
        let names: Vec<Name> = endpoints.into_iter().cloned().collect();
        let effective = policy.effective(&names);
        for w in self.workloads.iter().filter(|w| w.idle.is_some()) {
            let from = effective
                .iter()
                .find(|(_, e)| e.flows.iter().any(|f| f.to == w.name));
            if let Some((from, _)) = from {
                errs.push(ValidationError::new(
                    format!("workload[{}].idle", w.name),
                    format!(
                        "the policy lets `{from}` connect to it, which wouldn't wake it: only \
                         connections to published ports and a Tailscale Service do"
                    ),
                ));
            }
        }

        if errs.is_empty() { Ok(()) } else { Err(errs) }
    }
}

/// Checks on a database: its fields, and that the resources it makes
/// (a workload and a volume named like it, and its secrets) don't clash.
fn check_database(
    db: &DatabaseSpec,
    volumes: &BTreeSet<&Name>,
    workloads: &BTreeSet<&Name>,
    secrets: &BTreeSet<&Name>,
    errs: &mut Vec<ValidationError>,
) {
    let mut err = |field: &str, msg: String| {
        errs.push(ValidationError::new(
            format!("database[{}]{field}", db.name),
            msg,
        ));
    };
    if workloads.contains(&db.name) {
        err(
            "",
            "a workload has the same name (a database runs as a workload of its name)".into(),
        );
    }
    if volumes.contains(&db.name) {
        err(
            "",
            "a volume has the same name (a database keeps its data on a volume of its name)".into(),
        );
    }
    if db.password_secret().is_none() || db.url_secret().is_none() {
        err(
            ".name",
            format!(
                "is too long: its secrets are named `<name>-password` and `<name>-url`, which \
                 must fit in {} bytes",
                Name::MAX_LEN
            ),
        );
    }
    if db.cpus == 0 {
        err(".cpus", "must be at least 1".into());
    }
    if db.memory < MIN_MEMORY {
        err(".memory", format!("must be at least {MIN_MEMORY}"));
    }
    if db.storage < MIN_VOLUME {
        err(".storage", format!("must be at least {MIN_VOLUME}"));
    }
    if db.image.as_deref().is_some_and(|i| i.trim().is_empty()) {
        err(
            ".image",
            "must not be empty (omit it for the default)".into(),
        );
    }
    if let Some(user) = &db.user
        && !is_sql_identifier(user)
    {
        err(
            ".user",
            format!("`{user}`: use lowercase letters, digits, and `_`, starting with a letter"),
        );
    }
    if let Some(name) = &db.database
        && !is_sql_identifier(name)
    {
        err(
            ".database",
            format!("`{name}`: use lowercase letters, digits, and `_`, starting with a letter"),
        );
    }
    for (k, v) in &db.config {
        if !is_setting_name(k) {
            err(".config", format!("`{k}` is not a setting name"));
        }
        if matches!(v, SettingValue::Str(s) if s.contains('\0')) {
            err(&format!(".config.{k}"), "contains a NUL byte".into());
        }
    }
    for (k, v) in &db.env {
        if DATABASE_RESERVED_ENV.contains(&k.as_str()) {
            err(
                &format!(".env.{k}"),
                "is set by ownlab (use `user` and `database`; the password is a secret)".into(),
            );
        }
        if let EnvValue::Secret { secret } = v
            && !secrets.contains(secret)
        {
            err(&format!(".env.{k}"), format!("unknown secret `{secret}`"));
        }
    }
    if let Some(b) = &db.backup
        && b.keep == 0
    {
        err(".backup.keep", "must be at least 1".into());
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

/// A workload that sleeps needs something to wake it, and must not be used in
/// ways that don't.
fn check_idle(w: &WorkloadSpec, idle: Duration, err: &mut impl FnMut(&str, String)) {
    if idle.as_std().is_zero() {
        err("idle", "must be at least 1s".into());
    }
    if w.is_job() {
        err("idle", "a job only runs on its schedule anyway".into());
    } else if w.ports.is_empty() && w.service.is_none() {
        err(
            "idle",
            "nothing would wake it: needs a published port (`ports`) or a Tailscale Service \
             (`service`)"
                .into(),
        );
    }
    if !w.sockets.is_empty() {
        err(
            "idle",
            "can't be used with `sockets`, which are only there while it runs".into(),
        );
    }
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
    if let Some(idle) = w.idle {
        check_idle(w, idle, &mut *err);
    }
    for (i, m) in w.mounts.iter().enumerate() {
        if !m.path.starts_with('/') {
            err(
                &format!("mounts[{i}].path"),
                "must be an absolute path".into(),
            );
        }
        // One would hide the other, or the whole image.
        let parts = |p: &str| -> Vec<String> {
            let parts = p.split('/').filter(|c| !matches!(*c, "" | "."));
            parts.map(str::to_owned).collect()
        };
        let path = parts(&m.path);
        if path.is_empty() || path.iter().any(|c| c == "..") {
            err(
                &format!("mounts[{i}].path"),
                "must be a directory below `/`, without `..`".into(),
            );
        } else if w.mounts[..i].iter().any(|o| parts(&o.path) == path) {
            err(
                &format!("mounts[{i}].path"),
                format!("another volume is mounted on `{}`", m.path),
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

/// Point manifests from before policies at what replaced their fields.
fn legacy_hint(e: toml::de::Error) -> Error {
    let msg = e.message();
    let legacy = [
        "`network`",
        "`networks`",
        "`allow`",
        "`egress`",
        "`buckets`",
        "`tailnet`",
        "`host_port`",
    ];
    if msg.starts_with("unknown field") && legacy.iter().any(|f| msg.contains(f)) {
        return Error::Legacy(e);
    }
    Error::Toml(e)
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
        let policy = Policy::parse_strict(&m.policy).unwrap();
        let names: Vec<Name> = m.workloads.iter().map(|w| w.name.clone()).collect();
        let e = &policy.effective(&names)[&api.name];
        assert_eq!(e.buckets[0].access, Access::ReadWrite);
        assert_eq!(e.egress[0].to_string(), "api.stripe.com:443/tcp");
        assert_eq!(e.flows[0].port.unwrap().port, 5432);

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

    const DATABASE_EXAMPLE: &str = include_str!("../../../examples/database.toml");

    #[test]
    fn database_example_is_valid() {
        let m = Manifest::from_toml(DATABASE_EXAMPLE).unwrap_or_else(|e| panic!("{e}"));
        let db = &m.databases[0];
        assert_eq!(db.name.as_str(), "app-db");
        assert_eq!(db.image(), "cgr.dev/chainguard/postgres:latest");
        assert_eq!((db.user(), db.database().as_str()), ("notes", "notes"));
        assert_eq!(db.config["max_connections"].to_string(), "200");
        assert_eq!(db.backup.as_ref().unwrap().keep, 14);
        assert!(db.query_stats);
        // The app reads a secret the database makes.
        assert!(matches!(
            &m.workloads[0].env["DATABASE_URL"],
            EnvValue::Secret { secret } if secret.as_str() == "app-db-url"
        ));
        let again = Manifest::from_toml(&m.to_toml().unwrap()).unwrap();
        assert_eq!(m, again);
    }

    #[test]
    fn database_problems() {
        let src = |extra: &str| format!("[[database]]\nname = \"db\"\n{extra}");
        let paths = |extra: &str| -> Vec<String> {
            match Manifest::from_toml(&src(extra)) {
                Ok(_) => Vec::new(),
                Err(Error::Invalid(errs)) => errs.into_iter().map(|e| e.path).collect(),
                Err(e) => panic!("{e}"),
            }
        };
        assert_eq!(paths(""), Vec::<String>::new());
        let fails = |extra: &str, field: &str| {
            let got = paths(extra);
            assert!(
                got.iter().any(|p| p == &format!("database[db]{field}")),
                "{extra}: {got:?}"
            );
        };
        fails("user = \"bad name\"", ".user");
        fails("database = \"x;drop\"", ".database");
        fails(
            "[database.env]\nPOSTGRES_PASSWORD = \"x\"",
            ".env.POSTGRES_PASSWORD",
        );
        fails("[database.config]\n\"bad key\" = 1", ".config");
        fails(
            "[database.backup]\nschedule = \"0 3 * * *\"\nkeep = 0",
            ".backup.keep",
        );

        // Its name and its secrets' names are taken.
        let clash = "[[volume]]\nname = \"db\"\nsize = \"1GiB\"\n";
        assert!(matches!(
            Manifest::from_toml(&format!("{clash}{}", src(""))),
            Err(Error::Invalid(_))
        ));
        let secret = "[[secret]]\nname = \"db-url\"\n";
        assert!(matches!(
            Manifest::from_toml(&format!("{secret}{}", src(""))),
            Err(Error::Invalid(_))
        ));
        // Workloads may read its secrets.
        let reader = "[[workload]]\nname = \"app\"\nkind = \"container\"\nimage = \"x\"\n\
                      [workload.env]\nDB = { secret = \"db-url\" }\n";
        assert!(Manifest::from_toml(&format!("{}\n{reader}", src(""))).is_ok());
    }

    /// The model is `proofs/Ownlab/Mounts.lean`.
    #[test]
    fn mounts_are_checked_as_the_model_says() {
        for line in include_str!("../testdata/mounts.txt").lines().skip(2) {
            let (mounts, valid) = line.split_once(" = ").unwrap();
            let mut m = Manifest::empty("p".parse().unwrap());
            for v in ["a", "b", "c"] {
                let v = serde_json::json!({ "name": v, "size": "1GiB" });
                m.volumes.push(serde_json::from_value(v).unwrap());
            }
            for (i, mount) in mounts.split(' ').enumerate() {
                let f: Vec<&str> = mount.split(':').collect();
                if m.workloads.last().is_none_or(|w| w.name.as_str() != f[0]) {
                    let w = serde_json::json!({ "name": f[0], "kind": "container", "image": "x" });
                    m.workloads.push(serde_json::from_value(w).unwrap());
                }
                let mount = serde_json::json!({
                    "volume": f[1], "path": format!("/{i}"), "read_only": f[2] == "ro",
                });
                let w = m.workloads.last_mut().unwrap();
                w.mounts.push(serde_json::from_value(mount).unwrap());
            }
            assert_eq!(m.validate().is_ok(), valid == "true", "{line}");
        }
    }

    #[test]
    fn mounts_have_places_of_their_own() {
        let ok = |paths: &[&str]| {
            let mut m = Manifest::empty("p".parse().unwrap());
            let mut mounts = Vec::new();
            for (i, path) in paths.iter().enumerate() {
                let v = serde_json::json!({ "name": format!("v{i}"), "size": "1GiB" });
                m.volumes.push(serde_json::from_value(v).unwrap());
                mounts.push(serde_json::json!({ "volume": format!("v{i}"), "path": path }));
            }
            let w = serde_json::json!({
                "name": "w", "kind": "container", "image": "x", "mounts": mounts,
            });
            m.workloads.push(serde_json::from_value(w).unwrap());
            m.validate().is_ok()
        };
        assert!(ok(&["/data/sub", "/data", "/database"]));
        assert!(!ok(&["/data", "/data"]));
        assert!(!ok(&["/data", "//data/./"]));
        assert!(!ok(&["/"]));
        assert!(!ok(&["/data/.."]));
        assert!(!ok(&["data"]));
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
            policy = """
            x -> y:80
            x -> ghost:80
            x -> bucket:nope
            x => y
            """

            [[workload]]
            name = "x"
            kind = "container"
            image = "alpine"
            disk = "10GiB"

            [[workload]]
            name = "y"
            kind = "container"
            image = "alpine"
        "#;
        let Err(Error::Invalid(errs)) = Manifest::from_toml(src) else {
            panic!("expected validation errors");
        };
        let paths: Vec<_> = errs.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"workload[x].disk"), "{paths:?}");
        // The first line follows `"""` directly.
        assert_eq!(
            paths
                .iter()
                .filter(|p| p.starts_with("policy"))
                .collect::<Vec<_>>(),
            [&"policy:2", &"policy:3", &"policy:4"]
        );
    }

    #[test]
    fn only_what_a_connection_can_wake_may_sleep() {
        let problems = |fields: &str, policy: &str| -> Vec<String> {
            let src = format!(
                "policy = \"{policy}\"\n\
                 [[workload]]\nname=\"a\"\nkind=\"container\"\nimage=\"x\"\n{fields}\n\
                 [[workload]]\nname=\"b\"\nkind=\"container\"\nimage=\"x\"\n"
            );
            match Manifest::from_toml(&src) {
                Ok(_) => Vec::new(),
                Err(Error::Invalid(errs)) => errs
                    .iter()
                    .map(|e| {
                        assert_eq!(e.path, "workload[a].idle", "{e}");
                        e.message.clone()
                    })
                    .collect(),
                Err(e) => panic!("{e}"),
            }
        };
        let port = "idle=\"10m\"\nports=[{host=8080,guest=80}]";
        let service = "idle=\"10m\"\nservice={name=\"s\",endpoints=[\"tcp:80\"]}";
        let egress = "a -> b\\na -> internet: a.example:443";
        for fields in [port, service] {
            assert_eq!(problems(fields, egress), [""; 0]);
        }
        for (fields, policy, why) in [
            ("idle=\"10m\"", "", "nothing would wake it"),
            (port, "b -> a:80", "the policy lets `b` connect to it"),
            (port, "* -> a", "connect to it"),
            (&port.replace("10m", "0s"), "", "at least 1s"),
            (&format!("{port}\nschedule=\"@daily\""), "", "a job"),
            (
                &format!("{port}\nsockets=[{{name=\"s\",path=\"/s\"}}]"),
                "",
                "`sockets`",
            ),
        ] {
            let got = problems(fields, policy);
            assert_eq!(got.len(), 1, "{got:?}");
            assert!(got[0].contains(why), "{got:?}");
        }
    }

    #[test]
    fn legacy_fields_point_at_the_policy() {
        for src in [
            "[[network]]\nname = \"a\"\n",
            "[[workload]]\nname=\"a\"\nkind=\"vm\"\nimage=\"/x\"\negress=[\"*:443\"]\n",
        ] {
            let err = Manifest::from_toml(src).unwrap_err();
            assert!(matches!(err, Error::Legacy(_)), "{err}");
            assert!(err.to_string().contains("policy"), "{err}");
        }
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
