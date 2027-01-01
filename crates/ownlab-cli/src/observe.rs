//! `ownlab top`, `ownlab events`, `ownlab system-log`, and `ownlab tailnet
//! status`.

use std::collections::HashMap;
use std::io::Write as _;
use std::time::{Duration, Instant};

use anyhow::Result;
use http_body_util::BodyExt as _;
use ownlab_api::status::{Event, InstanceStats, LogRecord, TailnetServiceStatus, TailscaleStatus};

use super::{Ctx, Output, q, table};

fn stats_path(ctx: &Ctx, all: bool) -> String {
    if all {
        "/v1/stats".into()
    } else {
        format!("/v1/stats?project={}", ctx.project)
    }
}

fn rate(bytes: u64) -> String {
    if bytes == 0 {
        "-".into()
    } else {
        format!("{}/s", bytesize::ByteSize(bytes))
    }
}

/// Render one frame from two samples `dt` apart.
fn render(prev: &[InstanceStats], cur: &[InstanceStats], dt: f64, all: bool) -> Vec<Vec<String>> {
    let before: HashMap<&str, &InstanceStats> =
        prev.iter().map(|s| (s.instance.as_str(), s)).collect();
    // A fixed order (by project, workload, instance) keeps rows where the
    // eye left them: sorting by live CPU made near-idle rows swap places on
    // every refresh.
    let mut cur: Vec<&InstanceStats> = cur.iter().collect();
    cur.sort_by(|a, b| {
        (&a.project, &a.workload, &a.instance).cmp(&(&b.project, &b.workload, &b.instance))
    });
    let rows: Vec<Vec<String>> = cur
        .into_iter()
        .map(|s| {
            let p = before.get(s.instance.as_str()).copied();
            let d = |f: fn(&InstanceStats) -> u64| {
                p.map_or(0, |p| {
                    #[allow(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        clippy::cast_precision_loss
                    )]
                    let r = (f(s).saturating_sub(f(p)) as f64 / dt) as u64;
                    r
                })
            };
            let cpu = p.map_or(0.0, |p| {
                (s.cpu_seconds - p.cpu_seconds).max(0.0) / dt * 100.0
            });
            let mut row = vec![s.instance.clone(), s.workload.to_string()];
            if all {
                row.push(s.project.to_string());
            }
            row.extend([
                ownlab_api_state(s),
                format!("{cpu:.1}%"),
                format!("{}", s.cpus),
                format!(
                    "{} / {}",
                    bytesize::ByteSize(s.rss),
                    bytesize::ByteSize(s.memory)
                ),
                rate(d(|s| s.net_rx)),
                rate(d(|s| s.net_tx)),
                rate(d(|s| s.disk_read)),
                rate(d(|s| s.disk_write)),
            ]);
            row
        })
        .collect();
    let mut header: Vec<String> = vec!["INSTANCE".into(), "WORKLOAD".into()];
    if all {
        header.push("PROJECT".into());
    }
    header.extend(
        [
            "STATE",
            "CPU",
            "VCPUS",
            "MEMORY",
            "NET IN",
            "NET OUT",
            "DISK READ",
            "DISK WRITE",
        ]
        .map(String::from),
    );
    std::iter::once(header).chain(rows).collect()
}

fn ownlab_api_state(s: &InstanceStats) -> String {
    serde_json::to_value(s.state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

pub async fn top(ctx: &Ctx, all: bool, once: bool, interval: Duration) -> Result<()> {
    let path = stats_path(ctx, all);
    if ctx.output == Output::Json {
        let cur: Vec<InstanceStats> = ctx.client.get(&path).await?;
        println!("{}", serde_json::to_string_pretty(&cur)?);
        return Ok(());
    }
    let mut prev: Vec<InstanceStats> = ctx.client.get(&path).await?;
    let mut at = Instant::now();
    // The first frame needs two samples for rates.
    tokio::time::sleep(if once {
        Duration::from_secs(1)
    } else {
        interval.min(Duration::from_secs(1))
    })
    .await;
    loop {
        let cur: Vec<InstanceStats> = ctx.client.get(&path).await?;
        let now = Instant::now();
        let dt = now.duration_since(at).as_secs_f64().max(0.001);
        let rows = render(&prev, &cur, dt, all);
        if !once {
            // Clear the screen and move home.
            print!("\x1b[H\x1b[2J");
            println!(
                "ownlab top: {} instance{}, every {}s (Ctrl-C to quit)\n",
                cur.len(),
                if cur.len() == 1 { "" } else { "s" },
                interval.as_secs_f64()
            );
        }
        if rows.len() == 1 {
            println!("no running instances");
        } else {
            table(&rows);
        }
        std::io::stdout().flush()?;
        if once {
            return Ok(());
        }
        prev = cur;
        at = now;
        tokio::time::sleep(interval).await;
    }
}

fn clock(t: time::OffsetDateTime) -> String {
    t.format(&time::macros::format_description!(
        "[year]-[month]-[day] [hour]:[minute]:[second]Z"
    ))
    .unwrap_or_default()
}

fn print_event(e: &Event) {
    let time = clock(e.time);
    let what = match &e.workload {
        Some(w) if e.kind == "instance" => format!("{} {} ({w})", e.kind, e.name),
        Some(w) => format!("{} {w}/{}", e.kind, e.name),
        None => format!("{} {}", e.kind, e.name),
    };
    let detail = e
        .detail
        .as_ref()
        .map(|d| format!(": {d}"))
        .unwrap_or_default();
    println!("{time}  {:<10} {what} {}{detail}", e.project, e.action);
}

pub async fn events(ctx: &Ctx, all: bool, follow: bool, tail: usize) -> Result<()> {
    let mut path = format!("/v1/events?follow={follow}&tail={tail}");
    if !all {
        path.push_str(&format!("&project={}", q(ctx.project.as_str())));
    }
    print_lines(ctx, &path, print_event).await
}

/// ownlab's own log.
pub async fn system_log(ctx: &Ctx, follow: bool, tail: usize) -> Result<()> {
    let path = format!("/v1/system-log?follow={follow}&tail={tail}");
    print_lines(ctx, &path, print_record).await
}

fn print_record(r: &LogRecord) {
    let mut line = format!(
        "{}  {:<5} {}: {}",
        clock(r.time),
        r.level,
        r.target,
        r.message
    );
    for (k, v) in &r.fields {
        line.extend([" ", k, "=", v]);
    }
    println!("{line}");
}

/// Print a stream of JSON lines as they come.
async fn print_lines<T: serde::de::DeserializeOwned>(
    ctx: &Ctx,
    path: &str,
    print: impl Fn(&T),
) -> Result<()> {
    let mut body = ctx.client.stream(path).await?;
    let mut buf: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame?.into_data() else {
            continue;
        };
        buf.extend_from_slice(&data);
        while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            if ctx.output == Output::Json {
                std::io::stdout().write_all(&line)?;
            } else if let Ok(e) = serde_json::from_slice::<T>(&line) {
                print(&e);
            }
            std::io::stdout().flush()?;
        }
    }
    Ok(())
}

pub async fn tailscale(ctx: &Ctx) -> Result<()> {
    let st: TailscaleStatus = ctx.client.get("/v1/tailscale").await?;
    if ctx.json(&st)? {
        return Ok(());
    }
    if !st.enabled {
        println!(
            "Tailscale is not enabled. Add this to the daemon's config.toml and restart it:\n"
        );
        println!("  [tailscale]\n  enabled = true");
        return Ok(());
    }
    let state = st.state.as_deref().unwrap_or("starting");
    println!("state:      {state}");
    if let Some(url) = &st.auth_url {
        println!("log in:     {url}");
    }
    // Before login, tailscaled reports the OS hostname; skip it until then.
    if let (Some(h), Some(dns)) = (&st.hostname, &st.dns_name) {
        println!("node:       {h} ({dns})");
    }
    if !st.addresses.is_empty() {
        println!("addresses:  {}", st.addresses.join(", "));
    }
    for r in &st.advertised_routes {
        let approved = st.approved_routes.contains(r);
        println!(
            "route:      {r} ({})",
            if approved {
                "approved"
            } else {
                "not approved yet: approve it in the Tailscale admin console"
            }
        );
    }
    for svc in &st.services {
        print_service(svc);
    }
    if let Some(ip) = st.addresses.iter().find(|a| !a.contains(':')) {
        println!(
            "dns:        add a split-DNS nameserver {ip} for the domain ownlab.internal\n            (admin console → DNS → Add nameserver → Custom, restrict to domain)"
        );
    }
    if let Some(e) = &st.error {
        println!("error:      {e}");
    }
    Ok(())
}

fn print_service(svc: &TailnetServiceStatus) {
    let at = svc.dns_name.as_deref().unwrap_or("(no MagicDNS name)");
    println!(
        "service:    {} ({}/{}) at {at}",
        svc.name, svc.project, svc.workload
    );
    let instances = match svc.instances {
        0 => "no running instances".to_owned(),
        1 => "1 instance".to_owned(),
        n => format!("{n} instances"),
    };
    println!("            {}; {instances}", svc.endpoints.join(", "));
    if let Some(e) = &svc.error {
        println!("            error: {e}");
    } else if svc.addresses.is_empty() {
        println!(
            "            waiting for the tailnet: define {} in the admin console (Services), then \
             approve this node as a host there (or auto-approve it in the policy)",
            svc.name
        );
    } else {
        println!("            addresses: {}", svc.addresses.join(", "));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ownlab_api::resource::WorkloadKind;
    use ownlab_api::status::InstanceState;

    fn sample(cpu: f64, rx: u64) -> InstanceStats {
        InstanceStats {
            project: "default".parse().unwrap(),
            workload: "api".parse().unwrap(),
            instance: "api-abcde".into(),
            kind: WorkloadKind::Container,
            state: InstanceState::Running,
            cpus: 1,
            memory: 512 << 20,
            cpu_seconds: cpu,
            rss: 100 << 20,
            net_rx: rx,
            net_tx: 0,
            disk_read: 0,
            disk_write: 0,
            restarts: 0,
        }
    }

    #[test]
    fn computes_rates_between_samples() {
        let rows = render(&[sample(1.0, 0)], &[sample(1.5, 2048)], 2.0, false);
        assert_eq!(rows[0][0], "INSTANCE");
        let r = &rows[1];
        assert_eq!(r[3], "25.0%"); // 0.5 s of CPU in 2 s
        assert_eq!(r[6], "1.0 KiB/s");
        assert_eq!(r[7], "-");
    }

    #[test]
    fn row_order_does_not_depend_on_load() {
        let named = |name: &str, cpu: f64| InstanceStats {
            instance: name.into(),
            cpu_seconds: cpu,
            ..sample(0.0, 0)
        };
        let before = [named("api-a", 0.0), named("api-b", 0.0)];
        // Whichever is busier, the order stays the same.
        for (a, b) in [(2.0, 0.1), (0.1, 2.0)] {
            let rows = render(&before, &[named("api-b", b), named("api-a", a)], 1.0, false);
            assert_eq!([&rows[1][0], &rows[2][0]], ["api-a", "api-b"]);
        }
    }
}
