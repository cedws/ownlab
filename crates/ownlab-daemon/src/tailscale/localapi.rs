//! A client for tailscaled's `LocalAPI`, the HTTP API it serves on its unix
//! socket (what the `tailscale` CLI uses), so ownlab drives its tailscaled
//! without running the CLI.
//!
//! Request and response shapes follow `tailscale.com`'s `ipn` package (`Prefs`,
//! `MaskedPrefs`, `Options`, `ServeConfig`) and `ipnstate.Status`; JSON field
//! names are the Go field names.

use std::path::{Path, PathBuf};
use std::time::Duration;

use std::net::SocketAddr;

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::http::{Method, Request, StatusCode, header};
use ownlab_api::net::ServeMode;
use serde_json::{Value, json};

/// The Host header tailscaled requires on `LocalAPI` requests.
const HOST: &str = "local-tailscaled.sock";
/// `tailscale.com`'s `ipn.DefaultControlURL`.
pub const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
const TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct LocalApi {
    socket: PathBuf,
}

/// The preferences ownlab sets on its node, on top of tailscaled's defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodePrefs {
    pub control_url: String,
    pub hostname: String,
    pub routes: Vec<String>,
    pub tags: Vec<String>,
}

impl NodePrefs {
    /// A complete `ipn.Prefs`, as `tailscale up --reset` builds it: the
    /// non-zero defaults of `ipn.NewPrefs()` (fields left out decode as zero
    /// values), then ownlab's settings.
    fn full(&self) -> Value {
        let mut p = self.masked();
        let m = p.as_object_mut().expect("object");
        m.retain(|k, _| !k.ends_with("Set"));
        // NewPrefs: automatic update checks on, auto-apply unset.
        m.insert("AutoUpdate".into(), json!({ "Check": true, "Apply": null }));
        p
    }

    /// An `ipn.MaskedPrefs` that changes just the fields ownlab manages.
    fn masked(&self) -> Value {
        json!({
            "ControlURL": self.control_url,
            "ControlURLSet": true,
            "WantRunning": true,
            "WantRunningSet": true,
            // `--accept-routes=false`, `--accept-dns=false`: ownlab manages
            // the namespace's routing and DNS itself.
            "RouteAll": false,
            "RouteAllSet": true,
            "CorpDNS": false,
            "CorpDNSSet": true,
            // `--netfilter-mode=off`: ownlab's nftables table is the policy.
            "NetfilterMode": 0,
            "NetfilterModeSet": true,
            // `--snat-subnet-routes=false`: workloads see client addresses.
            "NoSNAT": true,
            "NoSNATSet": true,
            // `--stateful-filtering=false` (the default).
            "NoStatefulFiltering": true,
            "NoStatefulFilteringSet": true,
            "Hostname": self.hostname,
            "HostnameSet": true,
            "AdvertiseRoutes": self.routes,
            "AdvertiseRoutesSet": true,
            "AdvertiseTags": self.tags,
            "AdvertiseTagsSet": true,
        })
    }
}

impl LocalApi {
    pub fn new(socket: &Path) -> Self {
        Self {
            socket: socket.to_owned(),
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
        want: StatusCode,
    ) -> Result<Bytes> {
        let mut req = Request::builder()
            .method(method.clone())
            .uri(format!("/localapi/v0/{path}"))
            .header(header::HOST, HOST);
        if body.is_some() {
            req = req.header(header::CONTENT_TYPE, "application/json");
        }
        let body = body
            .map(serde_json::to_vec)
            .transpose()?
            .unwrap_or_default();
        let req = req.body(Full::new(Bytes::from(body)))?;
        let exchange = async {
            let resp = ownlab_client::unix::send(&self.socket, req).await?;
            let status = resp.status();
            let bytes = resp.into_body().collect().await?.to_bytes();
            anyhow::Ok((status, bytes))
        };
        let (status, bytes) = tokio::time::timeout(TIMEOUT, exchange)
            .await
            .map_err(|_| anyhow::anyhow!("no answer after {TIMEOUT:?}"))?
            .with_context(|| format!("tailscaled LocalAPI {method} {path}"))?;
        if status != want {
            bail!(
                "tailscaled LocalAPI {method} {path}: {status}: {}",
                error_text(&bytes)
            );
        }
        Ok(bytes)
    }

    /// `ipnstate.Status`.
    pub async fn status(&self) -> Result<Value> {
        let body = self
            .call(Method::GET, "status", None, StatusCode::OK)
            .await?;
        serde_json::from_slice(&body).context("decoding tailscaled status")
    }

    /// `apitype.WhoIsResponse`: whose device has a tailnet address, and in
    /// `CapMap` what the tailnet policy grants it toward this node.
    pub async fn whois(&self, addr: std::net::IpAddr) -> Result<Value> {
        let path = format!("whois?addr={addr}");
        let body = self.call(Method::GET, &path, None, StatusCode::OK).await?;
        serde_json::from_slice(&body).context("decoding tailscaled's whois answer")
    }

    /// Bring the node up with `prefs`, like `tailscale up --reset`: edit the
    /// preferences of a node that's already logged in, or start the backend
    /// (logging in with `auth_key`, or interactively without one; the login
    /// URL then shows up in the status as `AuthURL`).
    pub async fn up(&self, prefs: &NodePrefs, auth_key: Option<&str>) -> Result<()> {
        let st = self.status().await?;
        let logged_in = st["HaveNodeKey"].as_bool().unwrap_or(false);
        if logged_in {
            return self.edit_prefs(&prefs.masked()).await;
        }
        let opts = json!({
            "AuthKey": auth_key.unwrap_or_default(),
            "UpdatePrefs": prefs.full(),
        });
        self.call(Method::POST, "start", Some(&opts), StatusCode::NO_CONTENT)
            .await?;
        if auth_key.is_none() {
            self.call(
                Method::POST,
                "login-interactive",
                None,
                StatusCode::NO_CONTENT,
            )
            .await?;
        }
        Ok(())
    }

    /// Change the advertised routes only.
    pub async fn set_routes(&self, routes: &[String]) -> Result<()> {
        self.edit_prefs(&json!({
            "AdvertiseRoutes": routes,
            "AdvertiseRoutesSet": true,
        }))
        .await
    }

    /// Change the advertised Tailscale Services (`svc:<name>`) only.
    pub async fn set_services(&self, services: &[String]) -> Result<()> {
        self.edit_prefs(&json!({
            "AdvertiseServices": services,
            "AdvertiseServicesSet": true,
        }))
        .await
    }

    async fn edit_prefs(&self, masked: &Value) -> Result<()> {
        self.call(Method::PATCH, "prefs", Some(masked), StatusCode::OK)
            .await
            .map(drop)
    }

    /// Replace the node's whole serve configuration (`ipn.ServeConfig`).
    pub async fn set_serve_config(&self, config: &Value) -> Result<()> {
        self.call(Method::POST, "serve-config", Some(config), StatusCode::OK)
            .await
            .map(drop)
    }
}

/// `tailscale serve --https=<port> --set-path=<mount> <target>` for each
/// (port, mount, target) on the node `dns_name`: TLS with the node's
/// certificate on each port, proxying each mount point to its target.
pub fn https_proxies(dns_name: &str, mounts: &[(u16, &str, String)]) -> Value {
    let mut tcp = serde_json::Map::new();
    let mut web = serde_json::Map::new();
    for (port, mount, target) in mounts {
        tcp.insert(port.to_string(), json!({ "HTTPS": true }));
        let host = web
            .entry(format!("{dns_name}:{port}"))
            .or_insert_with(|| json!({ "Handlers": {} }));
        host["Handlers"][*mount] = json!({ "Proxy": target });
    }
    json!({ "TCP": tcp, "Web": web })
}

/// A Tailscale Service's endpoint, served by proxying to `target`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceEndpoint {
    pub mode: ServeMode,
    pub port: u16,
    pub target: SocketAddr,
}

/// An `ipn.ServiceConfig` for a Service, like `tailscale serve
/// --service=<name>` with each endpoint. `dns_name` is the Service's
/// DNS name on the tailnet, which HTTP endpoints are served for; `app_caps` are
/// passed to HTTP endpoints in the `Tailscale-App-Capabilities` header.
pub fn service_config(dns_name: &str, endpoints: &[ServiceEndpoint], app_caps: &[String]) -> Value {
    let mut tcp = serde_json::Map::new();
    let mut web = serde_json::Map::new();
    for e in endpoints {
        let handler = match e.mode {
            ServeMode::Tcp => json!({ "TCPForward": e.target.to_string() }),
            ServeMode::Https => json!({ "HTTPS": true }),
            ServeMode::Http => json!({ "HTTP": true }),
        };
        tcp.insert(e.port.to_string(), handler);
        if e.mode.is_http() {
            let mut proxy = json!({ "Proxy": format!("http://{}", e.target) });
            if !app_caps.is_empty() {
                proxy["AcceptAppCaps"] = json!(app_caps);
            }
            web.insert(
                format!("{dns_name}:{}", e.port),
                json!({ "Handlers": { "/": proxy } }),
            );
        }
    }
    let mut svc = serde_json::Map::new();
    svc.insert("TCP".into(), Value::Object(tcp));
    if !web.is_empty() {
        svc.insert("Web".into(), Value::Object(web));
    }
    Value::Object(svc)
}

/// `LocalAPI` errors come as `{"error": "..."}` or as plain text.
fn error_text(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v["error"].as_str().map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(body).trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefs() -> NodePrefs {
        NodePrefs {
            control_url: DEFAULT_CONTROL_URL.into(),
            hostname: "ownlab".into(),
            routes: vec!["10.80.0.0/12".into()],
            tags: vec!["tag:ownlab".into()],
        }
    }

    #[test]
    fn full_prefs_have_no_mask_fields_and_keep_defaults() {
        let p = prefs().full();
        let m = p.as_object().unwrap();
        assert!(m.keys().all(|k| !k.ends_with("Set")));
        assert_eq!(p["AutoUpdate"], json!({ "Check": true, "Apply": null }));
        assert_eq!(p["NoStatefulFiltering"], json!(true));
        assert_eq!(p["WantRunning"], json!(true));
        assert_eq!(p["AdvertiseTags"], json!(["tag:ownlab"]));
    }

    #[test]
    fn masked_prefs_set_every_field_they_carry() {
        let p = prefs().masked();
        let m = p.as_object().unwrap();
        for k in m.keys().filter(|k| !k.ends_with("Set")) {
            assert_eq!(m.get(&format!("{k}Set")), Some(&json!(true)), "{k}");
        }
    }

    #[test]
    fn https_proxies_match_tailscale_serve() {
        let c = https_proxies(
            "ownlab.tail1.ts.net",
            &[
                (443, "/v2/", "http://127.0.0.1:5000/v2".into()),
                (443, "/", "http://127.0.0.1:5080".into()),
                (8443, "/", "http://127.0.0.1:5000".into()),
            ],
        );
        assert_eq!(
            c,
            json!({
                "TCP": { "443": { "HTTPS": true }, "8443": { "HTTPS": true } },
                "Web": {
                    "ownlab.tail1.ts.net:443": { "Handlers": {
                        "/v2/": { "Proxy": "http://127.0.0.1:5000/v2" },
                        "/": { "Proxy": "http://127.0.0.1:5080" }
                    } },
                    "ownlab.tail1.ts.net:8443": { "Handlers": {
                        "/": { "Proxy": "http://127.0.0.1:5000" }
                    } }
                }
            })
        );
    }

    #[test]
    fn service_config_matches_tailscale_serve() {
        let target = "127.0.0.1:40000".parse().unwrap();
        let ssh = "127.0.0.1:40001".parse().unwrap();
        let c = service_config(
            "grafana.tail1.ts.net",
            &[
                ServiceEndpoint {
                    mode: ServeMode::Https,
                    port: 443,
                    target,
                },
                ServiceEndpoint {
                    mode: ServeMode::Tcp,
                    port: 22,
                    target: ssh,
                },
            ],
            &["example.com/cap/grafana".into()],
        );
        assert_eq!(
            c,
            json!({
                "TCP": {
                    "443": { "HTTPS": true },
                    "22": { "TCPForward": "127.0.0.1:40001" }
                },
                "Web": { "grafana.tail1.ts.net:443": { "Handlers": { "/": {
                    "Proxy": "http://127.0.0.1:40000",
                    "AcceptAppCaps": ["example.com/cap/grafana"]
                } } } }
            })
        );
        // TCP only: no web server, no capabilities.
        let c = service_config(
            "git.tail1.ts.net",
            &[ServiceEndpoint {
                mode: ServeMode::Tcp,
                port: 22,
                target: ssh,
            }],
            &[],
        );
        assert_eq!(
            c,
            json!({ "TCP": { "22": { "TCPForward": "127.0.0.1:40001" } } })
        );
    }

    #[test]
    fn errors_are_unwrapped() {
        assert_eq!(error_text(br#"{"error":"bad"}"#), "bad");
        assert_eq!(error_text(b"plain\n"), "plain");
    }
}
