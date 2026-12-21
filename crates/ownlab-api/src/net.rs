//! Network policy primitives: ports, published ports, and egress rules.
//!
//! These types use compact string forms in manifests (`"5432/tcp"`,
//! `"api.stripe.com:443"`) and are parsed into structured values.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::IpNet;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Transport protocol.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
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
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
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

/// How tailscaled serves a Tailscale Service endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ServeMode {
    /// HTTPS with the Service's tailnet certificate, proxied to the
    /// workload as HTTP.
    Https,
    /// Plain HTTP, proxied to the workload.
    Http,
    /// TCP connections forwarded as they are.
    Tcp,
}

impl ServeMode {
    /// Whether tailscaled proxies HTTP requests (and so adds identity
    /// headers).
    pub fn is_http(self) -> bool {
        matches!(self, Self::Https | Self::Http)
    }
}

impl FromStr for ServeMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "https" => Ok(Self::Https),
            "http" => Ok(Self::Http),
            "tcp" => Ok(Self::Tcp),
            other => Err(format!(
                "unknown endpoint type `{other}` (expected https, http or tcp)"
            )),
        }
    }
}

impl fmt::Display for ServeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Https => "https",
            Self::Http => "http",
            Self::Tcp => "tcp",
        })
    }
}

/// An endpoint of a Tailscale Service: `"https:443:3000"` serves HTTPS on
/// the Service's port 443 and proxies to the workload's port 3000; without
/// the last part (`"tcp:22"`) the workload's port is the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(try_from = "String", into = "String")]
pub struct ServiceEndpoint {
    pub mode: ServeMode,
    /// Port on the Service's tailnet address.
    pub port: u16,
    /// Port inside the workload.
    pub target: u16,
}

impl FromStr for ServiceEndpoint {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split(':');
        let (Some(mode), Some(port)) = (parts.next(), parts.next()) else {
            return Err(format!(
                "endpoint `{s}` must have the form type:port[:workload-port], e.g. https:443:8080"
            ));
        };
        let mode = mode.parse()?;
        let port = parse_port(port)?;
        let target = parts.next().map_or(Ok(port), parse_port)?;
        if parts.next().is_some() {
            return Err(format!(
                "endpoint `{s}` must have the form type:port[:workload-port]"
            ));
        }
        Ok(Self { mode, port, target })
    }
}

impl TryFrom<String> for ServiceEndpoint {
    type Error = String;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<ServiceEndpoint> for String {
    fn from(e: ServiceEndpoint) -> Self {
        e.to_string()
    }
}

impl fmt::Display for ServiceEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.mode, self.port)?;
        if self.target != self.port {
            write!(f, ":{}", self.target)?;
        }
        Ok(())
    }
}

/// Whether `s` looks like a Tailscale app capability name: a domain, then
/// a path (`example.com/cap/grafana`).
pub fn is_app_capability(s: &str) -> bool {
    s.split_once('/').is_some_and(|(domain, path)| {
        is_hostname(domain)
            && domain.contains('.')
            && !path.is_empty()
            && path
                .chars()
                .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
    })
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

    #[test]
    fn service_endpoints() {
        assert_eq!(
            "https:443:3000".parse::<ServiceEndpoint>().unwrap(),
            ServiceEndpoint {
                mode: ServeMode::Https,
                port: 443,
                target: 3000
            }
        );
        let tcp: ServiceEndpoint = "tcp:22".parse().unwrap();
        assert_eq!((tcp.mode, tcp.port, tcp.target), (ServeMode::Tcp, 22, 22));
        for s in ["https:443:3000", "tcp:22", "http:80"] {
            assert_eq!(s.parse::<ServiceEndpoint>().unwrap().to_string(), s);
        }
        // The workload port is only written when it differs.
        assert_eq!(
            "http:80:80".parse::<ServiceEndpoint>().unwrap().to_string(),
            "http:80"
        );
        for bad in [
            "443",
            "udp:53",
            "https:0",
            "tcp:22:0",
            "tcp:1:2:3",
            "https:",
        ] {
            assert!(bad.parse::<ServiceEndpoint>().is_err(), "{bad}");
        }
    }

    #[test]
    fn app_capabilities() {
        assert!(is_app_capability("example.com/cap/grafana"));
        assert!(is_app_capability("tailscale.com/cap/tsidp"));
        for bad in [
            "grafana",
            "example.com/",
            "localhost/cap",
            "example.com/a b",
            "/cap",
        ] {
            assert!(!is_app_capability(bad), "{bad}");
        }
    }
}
