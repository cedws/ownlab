//! Parsers for imperative flags (`--port`, `--volume`, `--env`).

use anyhow::{Context, Result, bail};
use ownlab_api::net::{PortMapping, Protocol};
use ownlab_api::resource::{EnvValue, Mount};

/// `HOST:GUEST[/tcp|udp]` or `BIND:HOST:GUEST[/proto]`.
pub fn port_mapping(s: &str) -> Result<PortMapping> {
    let (ports, protocol) = match s.rsplit_once('/') {
        Some((p, proto)) => (p, proto.parse::<Protocol>().map_err(anyhow::Error::msg)?),
        None => (s, Protocol::Tcp),
    };
    let parts: Vec<&str> = ports.rsplitn(3, ':').collect();
    let port = |p: &str| {
        p.parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .with_context(|| format!("`{p}` is not a port"))
    };
    let (host, guest, bind) = match parts.as_slice() {
        [guest, host] => (port(host)?, port(guest)?, None),
        [guest, host, bind] => (
            port(host)?,
            port(guest)?,
            Some(
                bind.trim_matches(['[', ']'])
                    .parse()
                    .context("bind address")?,
            ),
        ),
        _ => bail!("--port takes [BIND:]HOST:GUEST, got `{s}`"),
    };
    Ok(PortMapping {
        host,
        guest,
        protocol,
        bind,
    })
}

/// `VOLUME:/path[:ro]`.
pub fn mount(s: &str) -> Result<Mount> {
    let mut parts = s.split(':');
    let (Some(volume), Some(path)) = (parts.next(), parts.next()) else {
        bail!("--volume takes VOLUME:/path[:ro], got `{s}`");
    };
    let read_only = match parts.next() {
        None | Some("rw") => false,
        Some("ro") => true,
        Some(other) => bail!("unknown volume option `{other}` (use ro)"),
    };
    if let Some(more) = parts.next() {
        bail!("--volume takes VOLUME:/path[:ro], got `{s}` with `{more}` after it");
    }
    Ok(Mount {
        volume: volume.parse()?,
        path: path.to_owned(),
        read_only,
    })
}

/// `KEY=value` or `KEY@secret=NAME`.
pub fn env(s: &str) -> Result<(String, EnvValue)> {
    let (k, v) = s
        .split_once('=')
        .with_context(|| format!("--env takes KEY=value, got `{s}`"))?;
    if let Some(key) = k.strip_suffix("@secret") {
        return Ok((key.to_owned(), EnvValue::Secret { secret: v.parse()? }));
    }
    Ok((k.to_owned(), EnvValue::Literal(v.to_owned())))
}

/// A workload name derived from an image reference, e.g. `alpine-gkcbp`.
pub fn generated_name(image: &str) -> String {
    let random = uuid::Uuid::new_v4();
    let letters = random.as_bytes()[..5].iter();
    let letters: String = letters.map(|b| char::from(b'a' + b % 16)).collect();
    named(image, &letters)
}

fn named(image: &str, suffix: &str) -> String {
    let base = image.rsplit('/').next().unwrap_or(image);
    let base = base.split([':', '@']).next().unwrap_or(base);
    let mut clean: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .chars()
        .take(40)
        .collect();
    if clean.is_empty() || !clean.starts_with(|c: char| c.is_ascii_lowercase()) {
        clean.insert_str(0, "run-");
    }
    format!("{clean}-{suffix}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        let p = port_mapping("8080:80").unwrap();
        assert_eq!(
            (p.host, p.guest, p.protocol, p.bind),
            (8080, 80, Protocol::Tcp, None)
        );
        let p = port_mapping("0.0.0.0:53:5353/udp").unwrap();
        assert_eq!((p.host, p.guest, p.protocol), (53, 5353, Protocol::Udp));
        assert!(p.bind.is_some());
        assert!(port_mapping("80").is_err());
    }

    #[test]
    fn mounts_and_env() {
        let m = mount("pgdata:/var/lib/postgresql/data").unwrap();
        assert!(!m.read_only);
        assert!(mount("data:/srv:ro").unwrap().read_only);
        assert!(!mount("data:/srv:rw").unwrap().read_only);
        for bad in ["data", "data:/srv:r", "data:/srv:rw:ro", "Data:/srv"] {
            assert!(mount(bad).is_err(), "{bad}");
        }
        assert!(matches!(env("A=b=c").unwrap().1, EnvValue::Literal(v) if v == "b=c"));
        assert!(
            matches!(env("PW@secret=pg-pass").unwrap(), (k, EnvValue::Secret { .. }) if k == "PW")
        );
    }

    #[test]
    fn names_from_images() {
        let n = generated_name("docker.io/library/alpine:3.20");
        assert!(n.starts_with("alpine-"), "{n}");
        assert!(n.parse::<ownlab_api::name::Name>().is_ok());
        assert!(generated_name("ghcr.io/x/9lives").starts_with("run-9lives-"));
    }

    /// The model is `proofs/Ownlab/Client.lean`.
    #[test]
    fn names_are_made_as_the_model_says() {
        for line in include_str!("../testdata/generated.txt").lines().skip(2) {
            let w: Vec<&str> = line.split(' ').collect();
            assert_eq!(named(w[0], w[1]), w[2], "{line}");
            assert!(w[2].parse::<ownlab_api::name::Name>().is_ok(), "{line}");
        }
    }
}
