//! Interfaces and routes inside the namespace, managed with `ip`.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use anyhow::Result;
use sha2::{Digest, Sha256};

use crate::{METADATA_IP, S3_IP, TAP_PREFIX, run};

#[derive(Debug, Clone)]
pub struct Links {
    ip: PathBuf,
}

impl Links {
    pub fn new(ip: impl Into<PathBuf>) -> Self {
        Self { ip: ip.into() }
    }

    async fn ip(&self, args: &[&str]) -> Result<String> {
        run(&self.ip, args).await
    }

    /// One-time namespace setup: loopback, service addresses, forwarding.
    pub async fn init(&self) -> Result<()> {
        self.ip(&["link", "set", "lo", "up"]).await?;
        for addr in [METADATA_IP, S3_IP] {
            let _ = self
                .ip(&["addr", "add", &format!("{addr}/32"), "dev", "lo"])
                .await;
        }
        sysctl("net/ipv4/ip_forward", "1")?;
        // Don't answer ARP for loopback service addresses on TAPs with the
        // wrong interface; proxy ARP is enabled per TAP instead.
        sysctl("net/ipv4/conf/all/rp_filter", "0")?;
        Ok(())
    }

    /// Create a TAP for an instance on one network.
    pub async fn create_tap(
        &self,
        tap: &str,
        gateway: Ipv4Addr,
        instance_ip: Ipv4Addr,
    ) -> Result<()> {
        let _ = self.ip(&["link", "del", tap]).await;
        self.ip(&["tuntap", "add", "dev", tap, "mode", "tap"])
            .await?;
        sysctl(&format!("net/ipv4/conf/{tap}/proxy_arp"), "1")?;
        sysctl(&format!("net/ipv6/conf/{tap}/disable_ipv6"), "1").ok();
        self.ip(&["addr", "add", &format!("{gateway}/32"), "dev", tap])
            .await?;
        self.ip(&["link", "set", tap, "up"]).await?;
        self.ip(&["route", "replace", &format!("{instance_ip}/32"), "dev", tap])
            .await?;
        Ok(())
    }

    pub async fn delete_tap(&self, tap: &str) {
        let _ = self.ip(&["link", "del", tap]).await;
    }

    /// Delete every ownlab TAP (used at startup to clear leftovers).
    pub async fn delete_all_taps(&self) -> Result<()> {
        let out = self.ip(&["-o", "link", "show"]).await?;
        for line in out.lines() {
            if let Some(name) = line.split(": ").nth(1) {
                let name = name.split('@').next().unwrap_or(name);
                if name.starts_with(TAP_PREFIX) {
                    self.delete_tap(name).await;
                }
            }
        }
        Ok(())
    }
}

/// TAP name for an instance/network pair: short, stable, unique enough.
pub fn tap_name(instance: &str, network: &str) -> String {
    let h = Sha256::digest(format!("{instance}/{network}").as_bytes());
    format!("{TAP_PREFIX}{}", &hex::encode(h)[..12])
}

/// Locally administered unicast MAC derived from the instance and network.
pub fn mac_for(instance: &str, network: &str) -> String {
    let h = Sha256::digest(format!("mac/{instance}/{network}").as_bytes());
    format!(
        "06:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        h[0], h[1], h[2], h[3], h[4]
    )
}

fn sysctl(key: &str, value: &str) -> Result<()> {
    std::fs::write(format!("/proc/sys/{key}"), value)
        .map_err(|e| anyhow::anyhow!("sysctl {key}={value}: {e}"))
}
