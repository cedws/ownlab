//! A project's communication policy: which of its workloads and databases
//! may talk to each other, to its buckets, to the internet, and which are
//! reachable from the tailnet. Nothing else is allowed.
//!
//! The policy is text, one rule per line:
//!
//! ```text
//! # comments start with `#`
//! api -> db:5432                          # TCP unless `/udp` is written
//! api -> cache:6379, 6380
//! {web, api} <-> {web, api}               # both ways, any port
//! worker -> internet: api.stripe.com:443, *.docker.io:443
//! worker -> internet: *:53/udp            # any public address
//! api -> bucket:uploads (read-write)      # read (the default), write, read-write
//! tailnet -> api:443
//! * -> metrics:9100                       # `*`: every workload and database
//! ```
//!
//! Internet targets use the [`EgressRule`] syntax. A rule's targets need not
//! exist yet for it to parse; [`Policy::check`] reports unknown names.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::name::Name;
use crate::net::{EgressRule, EgressTarget, PortSpec, Protocol};
use crate::resource::{Access, BucketGrant};

/// A parsed policy.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub rules: Vec<Rule>,
}

/// One rule: a line of the policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// Line number in the source, from 1.
    pub line: usize,
    pub from: Source,
    pub to: Target,
    /// `<->`: the rule also holds from `to` to `from` (workloads only).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub both: bool,
}

/// Where connections come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Source {
    Tailnet,
    Group { group: Group },
}

/// Where connections go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Target {
    /// Workloads or databases of the project; no ports means any port.
    Group {
        group: Group,
        ports: Vec<PortSpec>,
    },
    Internet {
        targets: Vec<EgressRule>,
    },
    Bucket {
        bucket: Name,
        access: Access,
    },
}

/// A set of the project's workloads and databases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Group {
    /// `*`: all of them.
    All,
    Names {
        names: Vec<Name>,
    },
}

/// A problem on one line of a policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("policy line {line}: {message}")]
pub struct PolicyError {
    pub line: usize,
    pub message: String,
}

impl From<PolicyError> for ValidationError {
    fn from(e: PolicyError) -> Self {
        ValidationError::new(format!("policy:{}", e.line), e.message)
    }
}

/// Words that can't name a workload in a rule.
pub const KEYWORDS: &[&str] = &["internet", "tailnet", "bucket"];

impl Rule {
    /// Whether the rule names `n`: a workload, database, or bucket.
    pub fn names(&self, n: &Name) -> bool {
        let in_group = |g: &Group| matches!(g, Group::Names { names } if names.contains(n));
        matches!(&self.from, Source::Group { group } if in_group(group))
            || match &self.to {
                Target::Group { group, .. } => in_group(group),
                Target::Bucket { bucket, .. } => bucket == n,
                Target::Internet { .. } => false,
            }
    }
}

impl Group {
    /// The names it covers, out of `all`.
    pub fn members<'a>(&'a self, all: &'a [Name]) -> &'a [Name] {
        match self {
            Self::All => all,
            Self::Names { names } => names,
        }
    }
}

impl Policy {
    /// Parse a policy, returning every rule that parses and the problems
    /// with the others.
    pub fn parse(src: &str) -> (Self, Vec<PolicyError>) {
        let mut rules = Vec::new();
        let mut errs = Vec::new();
        for (i, raw) in src.lines().enumerate() {
            let line = i + 1;
            let text = raw.split('#').next().unwrap_or("").trim();
            if text.is_empty() {
                continue;
            }
            match parse_rule(text) {
                Ok((from, to, both)) => rules.push(Rule {
                    line,
                    from,
                    to,
                    both,
                }),
                Err(message) => errs.push(PolicyError { line, message }),
            }
        }
        (Self { rules }, errs)
    }

    /// Parse a policy, failing on any problem.
    pub fn parse_strict(src: &str) -> Result<Self, Vec<PolicyError>> {
        let (policy, errs) = Self::parse(src);
        if errs.is_empty() {
            Ok(policy)
        } else {
            Err(errs)
        }
    }

    /// Problems with the names the rules refer to.
    pub fn check(
        &self,
        endpoints: &BTreeSet<&Name>,
        buckets: &BTreeSet<&Name>,
    ) -> Vec<PolicyError> {
        let mut errs = Vec::new();
        for r in &self.rules {
            let err = |message: String| PolicyError {
                line: r.line,
                message,
            };
            let mut names: Vec<&Name> = Vec::new();
            if let Source::Group {
                group: Group::Names { names: n },
            } = &r.from
            {
                names.extend(n);
            }
            match &r.to {
                Target::Group {
                    group: Group::Names { names: n },
                    ..
                } => names.extend(n),
                Target::Bucket { bucket, .. } if !buckets.contains(bucket) => {
                    errs.push(err(format!("unknown bucket `{bucket}`")));
                }
                _ => {}
            }
            for n in names {
                if !endpoints.contains(n) {
                    errs.push(err(format!("unknown workload or database `{n}`")));
                }
            }
        }
        errs
    }

    /// What the policy allows each of `endpoints` (the project's workloads
    /// and databases), in the per-workload form the firewall, DNS, and S3
    /// use.
    pub fn effective(&self, endpoints: &[Name]) -> BTreeMap<Name, Effective> {
        let mut out: BTreeMap<Name, Effective> = endpoints
            .iter()
            .map(|n| (n.clone(), Effective::default()))
            .collect();
        for r in &self.rules {
            match (&r.from, &r.to) {
                (Source::Group { group: from }, Target::Group { group: to, ports }) => {
                    let pairs = from
                        .members(endpoints)
                        .iter()
                        .flat_map(|a| to.members(endpoints).iter().map(move |b| (a, b)));
                    let pairs: Vec<_> = if r.both {
                        pairs.flat_map(|(a, b)| [(a, b), (b, a)]).collect()
                    } else {
                        pairs.collect()
                    };
                    for (a, b) in pairs {
                        if !endpoints.contains(b) {
                            continue;
                        }
                        let Some(e) = out.get_mut(a) else { continue };
                        if ports.is_empty() {
                            e.flows.push(Flow {
                                to: b.clone(),
                                port: None,
                            });
                        }
                        for p in ports {
                            e.flows.push(Flow {
                                to: b.clone(),
                                port: Some(*p),
                            });
                        }
                    }
                }
                (Source::Group { group: from }, Target::Internet { targets }) => {
                    for a in from.members(endpoints) {
                        if let Some(e) = out.get_mut(a) {
                            e.egress.extend(targets.iter().cloned());
                        }
                    }
                }
                (Source::Group { group: from }, Target::Bucket { bucket, access }) => {
                    for a in from.members(endpoints) {
                        if let Some(e) = out.get_mut(a) {
                            grant(&mut e.buckets, bucket, *access);
                        }
                    }
                }
                (Source::Tailnet, Target::Group { group: to, ports }) => {
                    for b in to.members(endpoints) {
                        if let Some(e) = out.get_mut(b) {
                            e.tailnet.extend(ports.iter().copied());
                        }
                    }
                }
                // Refused by the parser.
                (Source::Tailnet, Target::Internet { .. } | Target::Bucket { .. }) => {}
            }
        }
        for e in out.values_mut() {
            e.flows.sort();
            e.flows.dedup();
            let mut seen = BTreeSet::new();
            e.egress.retain(|r| seen.insert(r.to_string()));
            e.tailnet.sort();
            e.tailnet.dedup();
        }
        out
    }
}

fn grant(grants: &mut Vec<BucketGrant>, bucket: &Name, access: Access) {
    let merge = |a: Access, b: Access| match (a, b) {
        (x, y) if x == y => x,
        _ => Access::ReadWrite,
    };
    if let Some(g) = grants.iter_mut().find(|g| &g.bucket == bucket) {
        g.access = merge(g.access, access);
    } else {
        grants.push(BucketGrant {
            bucket: bucket.clone(),
            access,
        });
    }
}

/// What one workload may do under a policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Effective {
    /// Connections it may open to other workloads and databases.
    pub flows: Vec<Flow>,
    pub egress: Vec<EgressRule>,
    pub buckets: Vec<BucketGrant>,
    /// Ports reachable from the tailnet.
    pub tailnet: Vec<PortSpec>,
}

/// A permitted connection to another workload or database.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Flow {
    pub to: Name,
    /// `None`: any port, TCP or UDP.
    pub port: Option<PortSpec>,
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

fn parse_rule(text: &str) -> Result<(Source, Target, bool), String> {
    let (left, right, both) = if let Some((l, r)) = text.split_once("<->") {
        (l, r, true)
    } else if let Some((l, r)) = text.split_once("->") {
        (l, r, false)
    } else {
        return Err("expected `->` or `<->`, e.g. `api -> db:5432`".into());
    };
    let (left, right) = (left.trim(), right.trim());

    let from = match left {
        "tailnet" => Source::Tailnet,
        "internet" => {
            return Err(
                "the internet can't open connections in; publish a port on the host instead".into(),
            );
        }
        l if l.starts_with("bucket:") => return Err("buckets don't open connections".into()),
        l => Source::Group {
            group: parse_group(l)?,
        },
    };

    let to = if let Some(rest) = keyword(right, "internet") {
        let rest = rest.trim_start().strip_prefix(':').ok_or(
            "write the destinations after `internet:`, e.g. `internet: api.stripe.com:443`",
        )?;
        let targets = rest
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(|t| {
                let rule: EgressRule = t.parse()?;
                if matches!(rule.target, EgressTarget::Cidr(ipnet::IpNet::V6(_))) {
                    return Err(format!(
                        "`{t}`: instances only have IPv4 addresses, so IPv6 rules never match"
                    ));
                }
                Ok(rule)
            })
            .collect::<Result<Vec<_>, String>>()?;
        if targets.is_empty() {
            return Err("`internet:` needs at least one destination, e.g. `*:443`".into());
        }
        Target::Internet { targets }
    } else if let Some(rest) = right.strip_prefix("bucket:") {
        let (name, access) = match rest.split_once('(') {
            Some((name, access)) => {
                let access = access
                    .trim()
                    .strip_suffix(')')
                    .ok_or("missing `)` after the access")?
                    .trim();
                let access = match access {
                    "read" => Access::Read,
                    "write" => Access::Write,
                    "read-write" => Access::ReadWrite,
                    other => {
                        return Err(format!(
                            "unknown access `{other}` (expected read, write, or read-write)"
                        ));
                    }
                };
                (name.trim(), access)
            }
            None => (rest.trim(), Access::Read),
        };
        Target::Bucket {
            bucket: name.parse().map_err(|e| format!("bucket: {e}"))?,
            access,
        }
    } else if keyword(right, "tailnet").is_some() {
        return Err(
            "the tailnet is reached by the host, not by workloads; to let the tailnet in, \
             write `tailnet -> <workload>:<port>`"
                .into(),
        );
    } else {
        let (group, ports) = split_ports(right)?;
        Target::Group {
            group: parse_group(group)?,
            ports,
        }
    };

    match (&from, &to) {
        (_, Target::Internet { .. } | Target::Bucket { .. }) if both => {
            Err("`<->` only joins workloads and databases; use `->`".into())
        }
        (Source::Tailnet, _) if both => Err("the tailnet only reaches in; use `->`".into()),
        (Source::Tailnet, Target::Group { ports, .. }) if ports.is_empty() => {
            Err("name the ports the tailnet may reach, e.g. `tailnet -> api:443`".into())
        }
        (Source::Tailnet, Target::Internet { .. } | Target::Bucket { .. }) => {
            Err("the tailnet can only reach workloads and databases".into())
        }
        _ => Ok((from, to, both)),
    }
}

/// `s` without a leading keyword, if it starts with it as a whole word.
fn keyword<'a>(s: &'a str, word: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(word)?;
    match rest.chars().next() {
        None => Some(rest),
        Some(c) if c == ':' || c.is_whitespace() => Some(rest),
        Some(_) => None,
    }
}

/// Split `group:ports` at the colon after the group.
fn split_ports(s: &str) -> Result<(&str, Vec<PortSpec>), String> {
    let at = if s.starts_with('{') {
        let close = s.find('}').ok_or("missing `}`")?;
        s[close..].find(':').map(|i| close + i)
    } else {
        s.find(':')
    };
    let Some(at) = at else {
        return Ok((s, Vec::new()));
    };
    let ports = s[at + 1..]
        .split(',')
        .map(str::trim)
        .map(|p| {
            if p.is_empty() {
                Err("empty port".to_owned())
            } else {
                p.parse::<PortSpec>()
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((s[..at].trim(), ports))
}

fn parse_group(s: &str) -> Result<Group, String> {
    let s = s.trim();
    if s == "*" {
        return Ok(Group::All);
    }
    let names: Vec<&str> = if let Some(inner) = s.strip_prefix('{') {
        let inner = inner.strip_suffix('}').ok_or("missing `}`")?;
        inner
            .split(',')
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .collect()
    } else {
        vec![s]
    };
    if names.is_empty() {
        return Err("empty group `{}`".into());
    }
    let mut out: Vec<Name> = Vec::new();
    for n in names {
        if KEYWORDS.contains(&n) {
            return Err(format!("`{n}` can't be used here"));
        }
        let name: Name = n.parse().map_err(|e| format!("{e}"))?;
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(Group::Names { names: out })
}

// ---------------------------------------------------------------------------
// Printing
// ---------------------------------------------------------------------------

/// A port as the policy writes it: TCP without a suffix.
#[derive(Debug)]
pub struct PolicyPort<'a>(pub &'a PortSpec);

impl fmt::Display for PolicyPort<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.protocol {
            Protocol::Tcp => write!(f, "{}", self.0.port),
            Protocol::Udp => write!(f, "{}/udp", self.0.port),
        }
    }
}

impl fmt::Display for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => f.write_str("*"),
            Self::Names { names } if names.len() == 1 => write!(f, "{}", names[0]),
            Self::Names { names } => {
                let names: Vec<&str> = names.iter().map(Name::as_str).collect();
                write!(f, "{{{}}}", names.join(", "))
            }
        }
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.from {
            Source::Tailnet => f.write_str("tailnet")?,
            Source::Group { group } => write!(f, "{group}")?,
        }
        f.write_str(if self.both { " <-> " } else { " -> " })?;
        match &self.to {
            Target::Group { group, ports } => {
                write!(f, "{group}")?;
                if !ports.is_empty() {
                    let ports: Vec<String> =
                        ports.iter().map(|p| PolicyPort(p).to_string()).collect();
                    write!(f, ":{}", ports.join(", "))?;
                }
                Ok(())
            }
            Target::Internet { targets } => {
                let targets: Vec<String> = targets.iter().map(egress_text).collect();
                write!(f, "internet: {}", targets.join(", "))
            }
            Target::Bucket { bucket, access } => {
                write!(f, "bucket:{bucket}")?;
                match access {
                    Access::Read => Ok(()),
                    Access::Write => f.write_str(" (write)"),
                    Access::ReadWrite => f.write_str(" (read-write)"),
                }
            }
        }
    }
}

/// An egress rule with TCP ports written without a suffix.
fn egress_text(r: &EgressRule) -> String {
    let s = r.to_string();
    s.strip_suffix("/tcp").map_or(s.clone(), str::to_owned)
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for r in &self.rules {
            writeln!(f, "{r}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        s.parse().unwrap()
    }

    const EXAMPLE: &str = "\
# the shop
api -> db:5432
api -> cache:6379, 53/udp
{web, api} <-> {web, api}
worker -> internet: api.stripe.com:443, *.docker.io:443, *:53/udp
api -> bucket:uploads (read-write)
report -> bucket:uploads
tailnet -> api:443
* -> metrics:9100
";

    #[test]
    fn parses_every_form() {
        let p = Policy::parse_strict(EXAMPLE).unwrap();
        assert_eq!(p.rules.len(), 8);
        assert_eq!(p.rules[0].line, 2);
        assert!(p.rules[2].both);
        let Target::Internet { targets } = &p.rules[3].to else {
            panic!()
        };
        assert_eq!(targets.len(), 3);
        assert!(matches!(
            p.rules[5].to,
            Target::Bucket {
                access: Access::Read,
                ..
            }
        ));
        assert_eq!(p.rules[6].from, Source::Tailnet);
        assert!(matches!(
            p.rules[7].from,
            Source::Group { group: Group::All }
        ));
    }

    #[test]
    fn prints_what_it_parses() {
        let p = Policy::parse_strict(EXAMPLE).unwrap();
        let text = p.to_string();
        let again = Policy::parse_strict(&text).unwrap();
        let strip = |p: Policy| -> Vec<_> {
            p.rules
                .into_iter()
                .map(|r| (r.from, r.to, r.both))
                .collect()
        };
        assert_eq!(strip(p), strip(again));
        assert!(text.contains("api -> db:5432\n"), "{text}");
        assert!(text.contains("api -> cache:6379, 53/udp\n"), "{text}");
        assert!(text.contains("report -> bucket:uploads\n"), "{text}");
    }

    #[test]
    fn reports_bad_lines() {
        for bad in [
            "api db",
            "api -> ",
            "internet -> api:80",
            "api <-> internet: *:443",
            "api -> internet",
            "api -> internet: [2001:db8::/32]:443",
            "api -> bucket:uploads (admin)",
            "tailnet -> api",
            "tailnet <-> api:80",
            "api -> tailnet",
            "api -> db:0",
            "{api, -> db",
            "Api -> db",
            "api -> {}",
            "tailnet -> internet: *:443",
            "bucket:x -> api",
        ] {
            let (_, errs) = Policy::parse(bad);
            assert_eq!(errs.len(), 1, "{bad}: {errs:?}");
            assert_eq!(errs[0].line, 1);
        }
    }

    #[test]
    fn keeps_good_rules_beside_bad_ones() {
        let (p, errs) = Policy::parse("api -> db:5432\nnonsense\nweb -> api:80\n");
        assert_eq!(p.rules.len(), 2);
        assert_eq!(errs[0].line, 2);
    }

    #[test]
    fn checks_names() {
        let p = Policy::parse_strict("api -> ghost:80\napi -> bucket:nope\n* -> api:1\n").unwrap();
        let (api, b) = (n("api"), n("b"));
        let errs = p.check(&[&api].into(), &[&b].into());
        assert_eq!(errs.iter().map(|e| e.line).collect::<Vec<_>>(), [1, 2]);
    }

    #[test]
    fn expands_into_per_workload_rules() {
        let p = Policy::parse_strict(EXAMPLE).unwrap();
        let all: Vec<Name> = ["api", "web", "db", "cache", "worker", "report", "metrics"]
            .into_iter()
            .map(n)
            .collect();
        let e = p.effective(&all);
        let api = &e[&n("api")];
        let to = |w: &str, port: Option<u16>| Flow {
            to: n(w),
            port: port.map(|port| PortSpec {
                port,
                protocol: Protocol::Tcp,
            }),
        };
        assert!(api.flows.contains(&to("db", Some(5432))));
        assert!(api.flows.contains(&to("web", None)));
        assert!(api.flows.contains(&to("metrics", Some(9100))));
        assert!(e[&n("web")].flows.contains(&to("api", None)));
        assert!(!e[&n("db")].flows.contains(&to("api", Some(5432))));
        assert_eq!(api.buckets[0].access, Access::ReadWrite);
        assert_eq!(e[&n("report")].buckets[0].access, Access::Read);
        assert_eq!(api.tailnet[0].port, 443);
        assert_eq!(e[&n("worker")].egress.len(), 3);
        assert_eq!(api.egress, []);
    }

    #[test]
    fn bucket_access_merges() {
        let p = Policy::parse_strict("a -> bucket:b (read)\na -> bucket:b (write)\n").unwrap();
        let e = p.effective(&[n("a")]);
        assert_eq!(e[&n("a")].buckets[0].access, Access::ReadWrite);
    }
}
