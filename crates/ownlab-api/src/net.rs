//! Network policy primitives: ports, published ports, and egress rules.
//!
//! These types use compact string forms in manifests (`"5432/tcp"`,
//! `"api.stripe.com:443"`) and are parsed into structured values.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Transport protocol.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
}

impl FromStr for Protocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tcp" => Ok(Self::Tcp),
            "udp" => Ok(Self::Udp),
            other => Err(format!("unknown protocol `{other}` (expected tcp or udp)")),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        })
    }
}

/// A port, optionally with a protocol: `"5432"`, `"5432/tcp"`, `"53/udp"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PortSpec {
    pub port: u16,
    pub protocol: Protocol,
}

impl FromStr for PortSpec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (port, protocol) = match s.split_once('/') {
            Some((p, proto)) => (p, proto.parse()?),
            None => (s, Protocol::default()),
        };
        let port = parse_port(port)?;
        Ok(Self { port, protocol })
    }
}

impl TryFrom<String> for PortSpec {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<PortSpec> for String {
    fn from(p: PortSpec) -> Self {
        p.to_string()
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.port, self.protocol)
    }
}

/// A port published from the host into a workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortMapping {
    /// Port on the host side.
    pub host: u16,
    /// Port inside the workload.
    pub guest: u16,
    #[serde(default)]
    pub protocol: Protocol,
    /// Host address to bind; defaults to loopback, so exposing to the LAN
    /// is an explicit decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<IpAddr>,
}

/// Destination of an egress rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EgressTarget {
    /// A DNS name, or `*.` and a name for its subdomains. ownlab's resolver
    /// pins resolved addresses into the firewall.
    Host(String),
    /// An address range, e.g. `10.0.0.0/8`.
    Cidr(IpNet),
    /// Any destination. Written as `*`.
    Any,
}

/// An allowed outbound destination: `"api.stripe.com:443"`,
/// `"10.0.0.0/8:5432/tcp"`, `"[2001:db8::/32]:443"`, `"*:53/udp"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EgressRule {
    pub target: EgressTarget,
    pub port: PortSpec,
}

impl FromStr for EgressRule {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (target, port) = s
            .rsplit_once(':')
            .ok_or_else(|| format!("egress rule `{s}` must have the form target:port"))?;
        let port: PortSpec = port.parse()?;
        let target = target
            .strip_prefix('[')
            .and_then(|t| t.strip_suffix(']'))
            .unwrap_or(target);

        let target = if target == "*" {
            EgressTarget::Any
        } else if let Ok(net) = target.parse::<IpNet>() {
            EgressTarget::Cidr(net)
        } else if let Ok(ip) = target.parse::<IpAddr>() {
            EgressTarget::Cidr(IpNet::from(ip))
        } else if is_hostname(target.strip_prefix("*.").unwrap_or(target)) {
            // `*.example.com` matches subdomains of example.com.
            EgressTarget::Host(target.to_ascii_lowercase())
        } else {
            return Err(format!("`{target}` is not a hostname, IP address, or CIDR"));
        };
        Ok(Self { target, port })
    }
}

impl TryFrom<String> for EgressRule {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<EgressRule> for String {
    fn from(r: EgressRule) -> Self {
        r.to_string()
    }
}

impl fmt::Display for EgressRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.target {
            EgressTarget::Host(h) => write!(f, "{h}:{}", self.port),
            EgressTarget::Cidr(IpNet::V6(n)) => write!(f, "[{n}]:{}", self.port),
            EgressTarget::Cidr(n) => write!(f, "{n}:{}", self.port),
            EgressTarget::Any => write!(f, "*:{}", self.port),
        }
    }
}

fn parse_port(s: &str) -> Result<u16, String> {
    match s.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("`{s}` is not a valid port (1-65535)")),
        Ok(p) => Ok(p),
    }
}

fn is_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_spec() {
        assert_eq!(
            "5432".parse::<PortSpec>().unwrap(),
            PortSpec {
                port: 5432,
                protocol: Protocol::Tcp
            }
        );
        assert_eq!(
            "53/udp".parse::<PortSpec>().unwrap().protocol,
            Protocol::Udp
        );
        assert!("0".parse::<PortSpec>().is_err());
        assert!("80/sctp".parse::<PortSpec>().is_err());
    }

    #[test]
    fn egress_rules_round_trip() {
        for s in [
            "api.stripe.com:443/tcp",
            "10.0.0.0/8:5432/tcp",
            "[2001:db8::/32]:443/tcp",
            "*:53/udp",
            "*.docker.io:443/tcp",
        ] {
            let rule: EgressRule = s.parse().unwrap();
            assert_eq!(rule.to_string(), s);
        }
        assert!(matches!(
            "1.1.1.1:53/udp".parse::<EgressRule>().unwrap().target,
            EgressTarget::Cidr(_)
        ));
        assert!("no-port".parse::<EgressRule>().is_err());
        assert!("bad host!:443".parse::<EgressRule>().is_err());
        assert_eq!(
            "*.Docker.IO:443".parse::<EgressRule>().unwrap().target,
            EgressTarget::Host("*.docker.io".into())
        );
        for bad in ["*.:443", "*example.com:443", "a.*.com:443", "*.*.com:443"] {
            assert!(bad.parse::<EgressRule>().is_err(), "{bad}");
        }
    }
}
