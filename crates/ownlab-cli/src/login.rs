//! `ownlab login`, `logout`, and `host`: daemons on other machines.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use ownlab_api::api::DaemonInfo;
use ownlab_api::auth::{Level, Scope};
use ownlab_client::Client;
use ownlab_client::hosts::{Host, Hosts, default_name, normalize_url};
use ownlab_client::login::{Browser, Device, Request, sign_out};

use crate::commands::LoginArgs;
use crate::{Output, default_socket, table};

/// What this machine's own daemon is called.
const LOCAL: &str = "local";

/// The daemon commands go to: the one named by `--host`, the one behind
/// `--socket`, or the one `ownlab host` selected.
pub fn client(host: Option<&str>, socket: Option<PathBuf>) -> Result<Client> {
    match (host, socket) {
        (Some(h), Some(_)) if h != LOCAL => {
            bail!(
                "both a host and a socket are given (--host, --socket, $OWNLAB_HOST, $OWNLAB_SOCKET)"
            )
        }
        (_, Some(s)) => Ok(Client::new(s)),
        (Some(LOCAL), None) => Ok(Client::new(default_socket())),
        (Some(h), None) => Client::remote(Hosts::open()?, h),
        (None, None) => {
            // Without a home directory there is nothing to have selected.
            let Ok(hosts) = Hosts::open() else {
                return Ok(Client::new(default_socket()));
            };
            match hosts.load()?.current {
                Some(h) => Client::remote(hosts, &h),
                None => Ok(Client::new(default_socket())),
            }
        }
    }
}

pub async fn login(a: LoginArgs) -> Result<()> {
    let url = normalize_url(&a.url)?;
    let machine = rustix::system::uname();
    let machine = machine.nodename().to_string_lossy();
    // A name of its own tells sign-ins from one machine apart.
    let client = match &a.name {
        Some(n) => format!("ownlab on {machine} ({n})"),
        None => format!("ownlab on {machine}"),
    };
    let name = a.name.unwrap_or_else(|| default_name(&url));
    if name == LOCAL || name.is_empty() || name.contains(char::is_whitespace) {
        bail!("a host can't be called `{name}`; choose another name with --as");
    }
    let hosts = Hosts::open()?;
    if let Some(h) = hosts.load()?.hosts.get(&name)
        && h.url != url
    {
        bail!(
            "`{name}` is already {}; choose another name with --as, or `ownlab logout {name}`",
            h.url
        );
    }
    let level = if a.admin {
        Level::Admin
    } else if a.read_only {
        Level::Read
    } else {
        Level::Write
    };
    let projects = a
        .only
        .iter()
        .map(|p| crate::name(p))
        .collect::<Result<_>>()?;
    let request = Request {
        url: url.clone(),
        client,
        // Through text, which sorts it.
        scope: Scope { level, projects }
            .to_string()
            .parse()
            .map_err(anyhow::Error::msg)?,
    };

    let tokens = if let Some(b) = browser(&request, a.device).await? {
        b.finish().await?
    } else {
        let d = Device::start(request).await?;
        let (page, code, _) = d.show();
        eprintln!(
            "On any machine on the tailnet, open\n\n    {page}\n\nand enter the code\n\n    \
                 {code}\n\nWaiting for it to be approved..."
        );
        d.finish().await?
    };

    let scope = tokens.scope.clone();
    let old = {
        let lock = hosts.lock().await?;
        let mut file = hosts.load()?;
        let old = file.hosts.insert(name.clone(), Host::new(&url, tokens));
        file.current = Some(name.clone());
        hosts.save(&lock, &file)?;
        old
    };
    // It would linger in the list of clients otherwise.
    if let Some(old) = old {
        let _ = sign_out(&old.url, &old.refresh_token).await;
    }
    let info: DaemonInfo = Client::remote(hosts, &name)?.get("/v1/info").await?;
    eprintln!(
        "Signed in to {url} (ownlab {}) with {scope} access.",
        info.version
    );
    eprintln!(
        "Commands now go to `{name}`; `ownlab host {LOCAL}` goes back to this machine's daemon."
    );
    Ok(())
}

/// Start signing in through a browser on this machine, if there is one.
async fn browser(request: &Request, device: bool) -> Result<Option<Browser>> {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    // Over SSH, a browser would open where nobody is looking.
    let remote = set("SSH_CONNECTION") || set("SSH_TTY");
    if device || remote || !(set("DISPLAY") || set("WAYLAND_DISPLAY")) {
        return Ok(None);
    }
    let b = Browser::start(request.clone()).await?;
    let page = b.page();
    if !open(&page).await {
        return Ok(None);
    }
    eprintln!(
        "Approve the sign-in in your browser. If it didn't open, go to\n\n    {page}\n\n\
         or, for a browser on another machine, use `ownlab login --device`."
    );
    Ok(Some(b))
}

/// Open a page in the user's browser; whether that seems to have worked.
async fn open(page: &str) -> bool {
    let child = tokio::process::Command::new("xdg-open")
        .arg(page)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(mut child) = child else {
        return false;
    };
    // It may stay for as long as the browser does.
    match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
        Ok(status) => status.is_ok_and(|s| s.success()),
        Err(_) => true,
    }
}

pub async fn logout(name: Option<String>) -> Result<()> {
    let hosts = Hosts::open()?;
    let lock = hosts.lock().await?;
    let mut file = hosts.load()?;
    let name = name
        .or_else(|| file.current.clone())
        .context("which host? See `ownlab host`")?;
    let host = file
        .hosts
        .remove(&name)
        .with_context(|| format!("not signed in to `{name}`"))?;
    if file.current.as_ref() == Some(&name) {
        file.current = None;
    }
    hosts.save(&lock, &file)?;
    drop(lock);
    match sign_out(&host.url, &host.refresh_token).await {
        Ok(()) => eprintln!("signed out of {name}"),
        Err(e) => eprintln!(
            "forgot {name}, but could not tell it ({e:#}): end this machine's access under \
             Settings at {}",
            host.url
        ),
    }
    Ok(())
}

pub async fn host(name: Option<String>, output: Output) -> Result<()> {
    let hosts = Hosts::open()?;
    if let Some(name) = name {
        let lock = match hosts.lock().await {
            Ok(l) => l,
            // Nowhere to save, but also nothing to change.
            Err(_) if name == LOCAL && hosts.load()?.current.is_none() => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut file = hosts.load()?;
        file.current = if name == LOCAL {
            None
        } else if file.hosts.contains_key(&name) {
            Some(name.clone())
        } else {
            bail!("not signed in to `{name}`; see `ownlab host`");
        };
        hosts.save(&lock, &file)?;
        eprintln!("commands now go to `{name}`");
        return Ok(());
    }
    let file = hosts.load()?;
    if output == Output::Json {
        let all: Vec<_> = file
            .hosts
            .iter()
            .map(|(n, h)| {
                serde_json::json!({
                    "name": n,
                    "url": h.url,
                    "scope": h.scope,
                    "current": file.current.as_ref() == Some(n),
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&all)?);
        return Ok(());
    }
    let row = |current: bool, name: &str, url: &str, access: &str| {
        let mark = if current { "*" } else { "" };
        [mark, name, url, access].map(str::to_owned).to_vec()
    };
    let mut rows = vec![
        row(false, "NAME", "ADDRESS", "ACCESS"),
        row(
            file.current.is_none(),
            LOCAL,
            &default_socket().display().to_string(),
            "admin",
        ),
    ];
    for (n, h) in &file.hosts {
        rows.push(row(file.current.as_ref() == Some(n), n, &h.url, &h.scope));
    }
    table(&rows);
    Ok(())
}
