//! Projects' policies ([`ownlab_api::policy`]): what they mean for each
//! workload, and moving stores from before policies over to them.
//!
//! The firewall, DNS, the metadata service, and S3 read a workload's
//! networking from its spec (`networks`, `flows`, `egress`, `tailnet`,
//! `buckets`). Those fields are never stored: [`derive`] fills them in from
//! the policy whenever a project is loaded or changed.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use ownlab_api::name::Name;
use ownlab_api::net::{EgressRule, PortSpec, Protocol};
use ownlab_api::policy::{Group, Policy, Rule, Source, Target};
use ownlab_api::resource::BucketGrant;
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use serde_json::{Map, Value};

use crate::store::Project;

/// Name of the network made for projects that have none.
pub const DEFAULT_NETWORK: &str = "default";

/// The project's network, if it has one yet.
pub fn network(p: &Project) -> Option<&Name> {
    p.networks.keys().next()
}

/// Set every workload's networking from the policy. Rules that don't parse
/// or name what doesn't exist are left out (commits refuse them; see
/// [`crate::daemon::project_problems`]).
pub fn derive(p: &mut Project) {
    let net: Vec<Name> = network(p).cloned().into_iter().collect();
    let (policy, _) = Policy::parse(&p.policy.source);
    let names: Vec<Name> = p.workloads.keys().cloned().collect();
    let mut effective = policy.effective(&names);
    for (name, w) in &mut p.workloads {
        let e = effective.remove(name).unwrap_or_default();
        w.spec.networks.clone_from(&net);
        w.spec.flows = e.flows;
        w.spec.egress = e.egress;
        w.spec.tailnet = e.tailnet;
        w.spec.buckets = e
            .buckets
            .into_iter()
            .filter(|g| p.buckets.contains_key(&g.bucket))
            .collect();
    }
}

// ---------------------------------------------------------------------------
// Migration
// ---------------------------------------------------------------------------

/// Fields of stored workload and database specs from before policies.
const LEGACY_WORKLOAD: &[&str] = &["networks", "allow", "egress", "buckets", "tailnet"];
const LEGACY_DATABASE: &[&str] = &["networks", "tailnet"];

#[derive(Default)]
struct Legacy {
    /// Key and record of each workload, database, and network.
    workloads: BTreeMap<String, Value>,
    databases: BTreeMap<String, Value>,
    networks: BTreeMap<String, Value>,
}

impl Legacy {
    fn needs_migration(&self) -> bool {
        let has = |recs: &BTreeMap<String, Value>, fields: &[&str]| {
            recs.values().any(|r| {
                r.get("spec")
                    .and_then(Value::as_object)
                    .is_some_and(|s| fields.iter().any(|f| s.contains_key(*f)))
            })
        };
        has(&self.workloads, LEGACY_WORKLOAD)
            || has(&self.databases, LEGACY_DATABASE)
            || has(&self.networks, &["policy"])
            || self.networks.len() > 1
    }
}

fn last(key: &str) -> &str {
    key.rsplit('/').next().unwrap_or_default()
}

fn spec(rec: &Value) -> &Map<String, Value> {
    static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);
    rec.get("spec").and_then(Value::as_object).unwrap_or(&EMPTY)
}

fn strings(spec: &Map<String, Value>, field: &str) -> Vec<String> {
    spec.get(field)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Rewrite every project whose records predate policies: its networking
/// rules become a policy that allows what they did, its networks become
/// one, and the old fields are removed. Runs when the store is opened;
/// does nothing once done.
pub fn migrate(db: &Database, table: TableDefinition<&str, &str>) -> Result<()> {
    let mut projects: BTreeMap<String, Legacy> = BTreeMap::new();
    let mut has_policy = BTreeSet::new();
    {
        let txn = db.begin_read()?;
        let t = txn.open_table(table)?;
        for item in t.iter()? {
            let (k, v) = item?;
            let k = k.value().to_owned();
            let mut parts = k.splitn(3, '/');
            let (Some(kind), Some(project)) = (parts.next(), parts.next()) else {
                continue;
            };
            if kind == "policy" {
                has_policy.insert(project.to_owned());
                continue;
            }
            if !matches!(kind, "workload" | "database" | "network") {
                continue;
            }
            let rec = serde_json::from_str::<Value>(v.value()).with_context(|| k.clone())?;
            let entry = projects.entry(project.to_owned()).or_default();
            let map = match kind {
                "workload" => &mut entry.workloads,
                "database" => &mut entry.databases,
                _ => &mut entry.networks,
            };
            map.insert(k.clone(), rec);
        }
    }
    projects.retain(|_, l| l.needs_migration());
    if projects.is_empty() {
        return Ok(());
    }

    let txn = db.begin_write()?;
    {
        let mut t = txn.open_table(table)?;
        for (project, legacy) in &projects {
            let (source, keep) = legacy_policy(legacy);
            tracing::info!(
                project,
                "moving networks and networking rules to the project's policy"
            );
            if !has_policy.contains(project) && !source.trim().is_empty() {
                let rec = crate::store::PolicyRecord {
                    source,
                    origin: ownlab_api::api::Origin::Cli,
                };
                let k = format!("policy/{project}/policy");
                t.insert(k.as_str(), serde_json::to_string(&rec)?.as_str())?;
            }
            for (k, rec) in &legacy.workloads {
                t.insert(k.as_str(), strip(rec, LEGACY_WORKLOAD)?.as_str())?;
            }
            for (k, rec) in &legacy.databases {
                t.insert(k.as_str(), strip(rec, LEGACY_DATABASE)?.as_str())?;
            }
            for (k, rec) in &legacy.networks {
                if Some(last(k)) == keep.as_deref() {
                    t.insert(k.as_str(), strip(rec, &["policy"])?.as_str())?;
                } else {
                    t.remove(k.as_str())?;
                }
            }
        }
    }
    txn.commit()?;
    Ok(())
}

/// Databases are no longer published on the host: a database that was
/// (`host_port`) is made reachable from the tailnet instead, by a rule
/// added to its project's policy.
pub fn migrate_host_ports(db: &Database, table: TableDefinition<&str, &str>) -> Result<()> {
    // (key, record, project, rule)
    let mut found: Vec<(String, Value, String, String)> = Vec::new();
    {
        let txn = db.begin_read()?;
        let t = txn.open_table(table)?;
        for item in t.range("database/".."database0")? {
            let (k, v) = item?;
            let k = k.value().to_owned();
            let rec = serde_json::from_str::<Value>(v.value()).with_context(|| k.clone())?;
            if !spec(&rec).contains_key("host_port") {
                continue;
            }
            let Some(project) = k.split('/').nth(1).map(str::to_owned) else {
                continue;
            };
            let name = spec(&rec)
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            // Both engines listen on Postgres's port.
            let rule = format!("tailnet -> {name}:5432");
            found.push((k, rec, project, rule));
        }
    }
    if found.is_empty() {
        return Ok(());
    }
    let txn = db.begin_write()?;
    {
        let mut t = txn.open_table(table)?;
        for (k, rec, project, rule) in &found {
            tracing::info!(
                project,
                key = k,
                "databases aren't published on the host any more; allowing the tailnet instead"
            );
            let pk = format!("policy/{project}/policy");
            let mut policy = match t.get(pk.as_str())? {
                Some(v) => serde_json::from_str::<crate::store::PolicyRecord>(v.value())?,
                None => crate::store::PolicyRecord {
                    source: String::new(),
                    origin: ownlab_api::api::Origin::Cli,
                },
            };
            if !policy.source.is_empty() && !policy.source.ends_with('\n') {
                policy.source.push('\n');
            }
            policy.source.push_str(&format!(
                "# Was published on the host (host_port); now reachable from the tailnet.\n{rule}\n"
            ));
            t.insert(pk.as_str(), serde_json::to_string(&policy)?.as_str())?;
            t.insert(k.as_str(), strip(rec, &["host_port"])?.as_str())?;
        }
    }
    txn.commit()?;
    Ok(())
}

fn strip(rec: &Value, fields: &[&str]) -> Result<String> {
    let mut rec = rec.clone();
    if let Some(spec) = rec.get_mut("spec").and_then(Value::as_object_mut) {
        for f in fields {
            spec.remove(*f);
        }
    }
    Ok(serde_json::to_string(&rec)?)
}

/// The policy that allows what a project's old rules did, and the network
/// to keep.
fn legacy_policy(l: &Legacy) -> (String, Option<String>) {
    let name = |s: &str| s.parse::<Name>().ok();
    let names = |v: Vec<Name>| Group::Names { names: v };
    let mut rules: Vec<Rule> = Vec::new();
    let mut rule = |from: Source, to: Target, both: bool| {
        rules.push(Rule {
            line: 0,
            from,
            to,
            both,
        });
    };

    // Who is on which network.
    let mut members: BTreeMap<String, Vec<Name>> = BTreeMap::new();
    let mut is_db: BTreeSet<Name> = BTreeSet::new();
    for rec in l.workloads.values() {
        let s = spec(rec);
        let Some(w) = s.get("name").and_then(Value::as_str).and_then(name) else {
            continue;
        };
        if rec.get("database").is_some_and(|d| !d.is_null()) {
            is_db.insert(w.clone());
        }
        let mut nets = strings(s, "networks");
        if nets.is_empty() {
            nets.push(DEFAULT_NETWORK.into());
        }
        for n in nets {
            members.entry(n).or_default().push(w.clone());
        }
    }
    let shares = |a: &Name, b: &Name| members.values().any(|m| m.contains(a) && m.contains(b));

    for rec in l.workloads.values() {
        let s = spec(rec);
        let Some(w) = s.get("name").and_then(Value::as_str).and_then(name) else {
            continue;
        };
        let from = || Source::Group {
            group: names(vec![w.clone()]),
        };
        // East-west rules, by target.
        let mut allow: BTreeMap<Name, Vec<PortSpec>> = BTreeMap::new();
        for a in s
            .get("allow")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let to = a.get("to").and_then(Value::as_str).and_then(name);
            let port = a
                .get("port")
                .and_then(Value::as_str)
                .and_then(|p| p.parse::<PortSpec>().ok());
            if let (Some(to), Some(port)) = (to, port) {
                allow.entry(to).or_default().push(port);
            }
        }
        for (to, ports) in allow {
            rule(
                from(),
                Target::Group {
                    group: names(vec![to]),
                    ports,
                },
                false,
            );
        }
        let egress: Vec<EgressRule> = strings(s, "egress")
            .iter()
            .filter_map(|e| e.parse().ok())
            .collect();
        if !egress.is_empty() {
            rule(from(), Target::Internet { targets: egress }, false);
        }
        let grants: Vec<BucketGrant> = s
            .get("buckets")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .unwrap_or_default();
        for g in grants {
            rule(
                from(),
                Target::Bucket {
                    bucket: g.bucket,
                    access: g.access,
                },
                false,
            );
        }
        let tailnet: Vec<PortSpec> = strings(s, "tailnet")
            .iter()
            .filter_map(|p| p.parse().ok())
            .collect();
        // A database's tailnet port is its database's `tailnet = true`.
        if !tailnet.is_empty() && !is_db.contains(&w) {
            rule(
                Source::Tailnet,
                Target::Group {
                    group: names(vec![w.clone()]),
                    ports: tailnet,
                },
                false,
            );
        }
    }

    // Open networks: their members reached each other on any port.
    for (key, rec) in &l.networks {
        let open = spec(rec).get("policy").and_then(Value::as_str) == Some("open");
        if let Some(m) = members.get(last(key)).filter(|m| open && m.len() > 1) {
            rule(
                Source::Group {
                    group: names(m.clone()),
                },
                Target::Group {
                    group: names(m.clone()),
                    ports: Vec::new(),
                },
                true,
            );
        }
    }

    // Databases: every workload sharing a network reached them.
    for rec in l.databases.values() {
        let s = spec(rec);
        let Some(db) = s.get("name").and_then(Value::as_str).and_then(name) else {
            continue;
        };
        let port = PortSpec {
            port: 5432,
            protocol: Protocol::Tcp,
        };
        let clients: Vec<Name> = members
            .values()
            .flatten()
            .filter(|w| **w != db && shares(w, &db))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if !clients.is_empty() {
            rule(
                Source::Group {
                    group: names(clients),
                },
                Target::Group {
                    group: names(vec![db.clone()]),
                    ports: vec![port],
                },
                false,
            );
        }
        if s.get("tailnet").and_then(Value::as_bool) == Some(true) {
            rule(
                Source::Tailnet,
                Target::Group {
                    group: names(vec![db]),
                    ports: vec![port],
                },
                false,
            );
        }
    }

    // Keep the default network, else the busiest one.
    let keep = l
        .networks
        .keys()
        .map(|k| last(k).to_owned())
        .max_by_key(|n| {
            (
                n == DEFAULT_NETWORK,
                members.get(n).map_or(0, Vec::len),
                std::cmp::Reverse(n.clone()),
            )
        });

    let mut source = String::new();
    if !rules.is_empty() {
        source.push_str("# Made from this project's networks and networking rules.\n");
        for r in &rules {
            source.push_str(&r.to_string());
            source.push('\n');
        }
    }
    (source, keep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn old_rules_become_a_policy() {
        let mut l = Legacy::default();
        let w = |name: &str, extra: Value| {
            let mut spec = json!({ "name": name, "kind": "container", "image": "x" });
            spec.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            json!({ "spec": spec, "stopped": false, "origin": "cli", "generation": 1 })
        };
        l.workloads.insert(
            "workload/p/api".into(),
            w(
                "api",
                json!({
                    "networks": ["backend"],
                    "allow": [{ "to": "cache", "port": "6379/tcp" }],
                    "egress": ["api.stripe.com:443/tcp", "*:53/udp"],
                    "buckets": [{ "bucket": "uploads", "access": "read-write" }],
                    "tailnet": ["443/tcp"],
                }),
            ),
        );
        l.workloads.insert(
            "workload/p/cache".into(),
            w("cache", json!({ "networks": ["backend"] })),
        );
        l.workloads.insert(
            "workload/p/lonely".into(),
            w("lonely", json!({ "networks": ["other"] })),
        );
        let mut db = w("db", json!({ "networks": ["backend"] }));
        db["database"] = json!("db");
        l.workloads.insert("workload/p/db".into(), db);
        l.databases.insert(
            "database/p/db".into(),
            json!({ "spec": { "name": "db", "networks": ["backend"], "tailnet": true } }),
        );
        l.networks.insert(
            "network/p/backend".into(),
            json!({ "spec": { "name": "backend", "policy": "open" } }),
        );
        l.networks.insert(
            "network/p/other".into(),
            json!({ "spec": { "name": "other", "policy": "isolated" } }),
        );
        assert!(l.needs_migration());

        let (source, keep) = legacy_policy(&l);
        assert_eq!(keep.as_deref(), Some("backend"));
        let policy = Policy::parse_strict(&source).unwrap_or_else(|e| panic!("{e:?}\n{source}"));
        let lines: Vec<String> = policy.rules.iter().map(ToString::to_string).collect();
        assert_eq!(
            lines,
            [
                "api -> cache:6379",
                "api -> internet: api.stripe.com:443, *:53/udp",
                "api -> bucket:uploads (read-write)",
                "tailnet -> api:443",
                "{api, cache, db} <-> {api, cache, db}",
                "{api, cache} -> db:5432",
                "tailnet -> db:5432",
            ],
            "{source}"
        );
    }

    #[test]
    fn database_host_ports_become_tailnet_rules() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.redb");
        let table: TableDefinition<&str, &str> = TableDefinition::new("state");
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut t = txn.open_table(table).unwrap();
                t.insert(
                    "database/p/pg",
                    r#"{"spec":{"name":"pg","host_port":15432},"origin":"cli"}"#,
                )
                .unwrap();
                t.insert(
                    "policy/p/policy",
                    r#"{"source":"api -> pg:5432","origin":"cli"}"#,
                )
                .unwrap();
            }
            txn.commit().unwrap();
        }
        let store = crate::store::Store::open(&path).unwrap();
        let p = store.load_project(&"p".parse().unwrap()).unwrap();
        assert!(
            p.policy.source.starts_with("api -> pg:5432\n"),
            "{}",
            p.policy.source
        );
        assert!(
            p.policy.source.ends_with("tailnet -> pg:5432\n"),
            "{}",
            p.policy.source
        );
        assert!(p.databases.contains_key(&"pg".parse::<Name>().unwrap()));
    }

    #[test]
    fn migrates_a_store_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.redb");
        let table: TableDefinition<&str, &str> = TableDefinition::new("state");
        {
            let db = Database::create(&path).unwrap();
            let txn = db.begin_write().unwrap();
            {
                let mut t = txn.open_table(table).unwrap();
                t.insert(
                    "workload/p/api",
                    r#"{"spec":{"name":"api","kind":"container","image":"x","networks":["default"],"egress":["*:443/tcp"]},"stopped":false,"origin":"cli","generation":3}"#,
                )
                .unwrap();
                t.insert(
                    "network/p/default",
                    r#"{"spec":{"name":"default","policy":"isolated"},"subnet":"10.80.0.0/24","origin":"cli"}"#,
                )
                .unwrap();
            }
            txn.commit().unwrap();
        }
        let store = crate::store::Store::open(&path).unwrap();
        let p = store.load_project(&"p".parse().unwrap()).unwrap();
        assert!(
            p.policy.source.contains("api -> internet: *:443"),
            "{}",
            p.policy.source
        );
        let api = &p.workloads[&"api".parse::<Name>().unwrap()];
        assert_eq!(api.generation, 3);
        assert_eq!(api.spec.egress.len(), 1);
        assert_eq!(api.spec.networks, ["default".parse::<Name>().unwrap()]);
        assert_eq!(
            p.networks[&"default".parse::<Name>().unwrap()]
                .subnet
                .to_string(),
            "10.80.0.0/24"
        );
        drop(store);
        // Opening again changes nothing.
        let store = crate::store::Store::open(&path).unwrap();
        assert_eq!(store.load_project(&"p".parse().unwrap()).unwrap(), p);
    }

    #[test]
    fn derives_workload_networking() {
        let mut p = Project::default();
        let spec: ownlab_api::resource::WorkloadSpec =
            serde_json::from_value(json!({ "name": "api", "kind": "container", "image": "x" }))
                .unwrap();
        p.workloads.insert(
            spec.name.clone(),
            crate::store::WorkloadRecord {
                spec,
                stopped: false,
                origin: ownlab_api::api::Origin::Cli,
                generation: 1,
                completed: None,
                database: None,
            },
        );
        p.policy.source = "api -> bucket:gone\napi -> internet: *:443\n".into();
        derive(&mut p);
        let api = &p.workloads[&"api".parse::<Name>().unwrap()].spec;
        assert_eq!(api.egress.len(), 1);
        assert_eq!(api.buckets, []);
        assert_eq!(api.networks, Vec::<Name>::new());
    }
}
