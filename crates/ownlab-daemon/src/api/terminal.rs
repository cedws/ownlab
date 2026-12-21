//! Logs, exec, and consoles.

use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use bytes::Bytes;
use futures_util::{Sink, SinkExt as _, Stream, StreamExt as _};
use hyper_util::rt::TokioIo;
use ownlab_api::api::{ExecParams, LogParams};
use ownlab_api::guest::AgentRequest;
use ownlab_api::name::Name;
use ownlab_api::resource::WorkloadKind;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_util::codec::{BytesCodec, Framed};

use super::workloads::load_workload;
use super::{ApiError, D, R, name};
use crate::daemon::{ConsoleHub, Daemon};

/// The most recent instance whose logs are kept, other than `current`.
fn previous_instance(workload_logs: &std::path::Path, current: Option<&str>) -> Option<String> {
    std::fs::read_dir(workload_logs)
        .ok()?
        .flatten()
        .filter(|e| e.file_name().to_str() != current)
        .filter_map(|e| {
            let modified = std::fs::metadata(e.path().join("console.log"))
                .or_else(|_| e.metadata())
                .ok()?
                .modified()
                .ok()?;
            Some((modified, e.file_name().into_string().ok()?))
        })
        .max()
        .map(|(_, name)| name)
}

/// Pick the instance a command refers to: the named one, or the newest
/// (preferring live instances).
fn pick_instance(
    d: &Daemon,
    project: &Name,
    wname: &Name,
    wanted: Option<&str>,
) -> Option<(String, bool)> {
    let rt = d.rt();
    let mut candidates: Vec<_> = rt
        .instances
        .values()
        .filter(|i| i.belongs_to(project, wname))
        .filter(|i| wanted.is_none_or(|w| w == i.status.name))
        .collect();
    candidates.sort_by_key(|i| (i.live(), i.status.id));
    candidates.last().map(|i| (i.status.name.clone(), i.live()))
}

pub(super) async fn logs(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
    Query(q): Query<LogParams>,
) -> R<Response> {
    let (project, wname) = (name(&project)?, name(&wname)?);
    load_workload(&d, &project, &wname)?;

    let workload_logs = d
        .cfg
        .data_dir
        .join("logs")
        .join(project.as_str())
        .join(wname.as_str());
    if q.previous {
        let current = pick_instance(&d, &project, &wname, None).map(|(n, _)| n);
        let Some(instance) = previous_instance(&workload_logs, current.as_deref()) else {
            return Err(ApiError::not_found(format!(
                "logs of an earlier instance of `{wname}`"
            )));
        };
        let file = workload_logs.join(&instance).join(if q.serial {
            "serial.log"
        } else {
            "console.log"
        });
        let body = tokio::fs::read(&file).await.unwrap_or_default();
        return Ok((
            [("x-ownlab-instance", HeaderSafe(&instance).to_string())],
            body,
        )
            .into_response());
    }

    // With --follow, wait for the first instance to appear.
    let mut picked = pick_instance(&d, &project, &wname, q.instance.as_deref());
    if picked.is_none() && q.follow {
        for _ in 0..600 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            picked = pick_instance(&d, &project, &wname, q.instance.as_deref());
            if picked.is_some() {
                break;
            }
        }
    }
    let Some((instance, _)) = picked else {
        return Ok(Body::empty().into_response());
    };
    let file = d
        .cfg
        .log_dir(project.as_str(), wname.as_str(), &instance)
        .join(if q.serial {
            "serial.log"
        } else {
            "console.log"
        });

    struct S {
        d: Arc<Daemon>,
        file: std::path::PathBuf,
        instance: String,
        offset: u64,
        follow: bool,
        done: bool,
    }
    let header_value = HeaderSafe(&instance).to_string();
    let state = S {
        d: d.clone(),
        file,
        instance,
        offset: 0,
        follow: q.follow,
        done: false,
    };
    let stream = futures_util::stream::unfold(state, |mut s| async move {
        loop {
            if s.done {
                return None;
            }
            let finished =
                s.d.rt()
                    .instances
                    .get(&s.instance)
                    .is_none_or(|i| i.finished);
            let chunk = read_from(&s.file, s.offset).await;
            if !chunk.is_empty() {
                s.offset += chunk.len() as u64;
                return Some((Ok::<Bytes, std::io::Error>(Bytes::from(chunk)), s));
            }
            // Rotated (see `logfile`): go on from the new file's start.
            if tokio::fs::metadata(&s.file)
                .await
                .is_ok_and(|m| m.len() < s.offset)
            {
                s.offset = 0;
                continue;
            }
            if !s.follow || finished {
                // One last read after the instance finished, then stop.
                s.done = true;
                let chunk = read_from(&s.file, s.offset).await;
                if chunk.is_empty() {
                    return None;
                }
                s.offset += chunk.len() as u64;
                return Some((Ok(Bytes::from(chunk)), s));
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header("x-ownlab-instance", header_value)
        .body(Body::from_stream(stream))
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

struct HeaderSafe<'a>(&'a str);
impl std::fmt::Display for HeaderSafe<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            &self
                .0
                .chars()
                .filter(char::is_ascii_graphic)
                .collect::<String>(),
        )
    }
}

async fn read_from(path: &std::path::Path, offset: u64) -> Vec<u8> {
    let Ok(mut f) = tokio::fs::File::open(path).await else {
        return Vec::new();
    };
    if tokio::io::AsyncSeekExt::seek(&mut f, std::io::SeekFrom::Start(offset))
        .await
        .is_err()
    {
        return Vec::new();
    }
    let mut buf = Vec::new();
    let _ = (&mut f).take(1 << 20).read_to_end(&mut buf).await;
    buf
}

fn switching(protocol: &'static str) -> Response {
    Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, protocol)
        .body(Body::empty())
        .expect("static response")
}

pub(super) async fn exec(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
    Query(q): Query<ExecParams>,
    req: Request,
) -> R<Response> {
    let mut agent = open_exec(&d, &project, &wname, &q).await?;
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let mut io = TokioIo::new(upgraded);
                let _ = tokio::io::copy_bidirectional(&mut io, &mut agent).await;
            }
            Err(e) => tracing::warn!("exec upgrade failed: {e}"),
        }
    });
    Ok(switching("ownlab-exec"))
}

/// Start a process in a container's instance: a connection to its guest
/// agent, which then carries [`ownlab_api::guest::frame`]s both ways.
pub(crate) async fn open_exec(
    d: &Daemon,
    project: &str,
    wname: &str,
    q: &ExecParams,
) -> R<tokio::net::UnixStream> {
    let (project, wname) = (name(project)?, name(wname)?);
    let rec = load_workload(d, &project, &wname)?;
    if rec.spec.kind == WorkloadKind::Vm {
        return Err(ApiError::bad(
            "exec is only available for containers; use `ownlab console` or SSH for VMs",
        ));
    }
    let argv: Vec<String> =
        serde_json::from_str(&q.argv).map_err(|e| ApiError::bad(format!("argv: {e}")))?;
    if argv.is_empty() {
        return Err(ApiError::bad("no command given"));
    }
    let (instance, live) = pick_instance(d, &project, &wname, q.instance.as_deref())
        .ok_or_else(|| ApiError::conflict(format!("`{wname}` has no instances")))?;
    let running = d
        .rt()
        .instances
        .get(&instance)
        .is_some_and(|i| i.status.state == ownlab_api::status::InstanceState::Running);
    if !live || !running {
        return Err(ApiError::conflict(format!(
            "instance {instance} is not running"
        )));
    }
    let socket = d.cfg.instance_dir(&instance).join("vsock.sock");
    // Right after boot the instance is running before its agent listens:
    // wait for it a little.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut agent = loop {
        match ownlab_vmm::vsock_connect(&socket, ownlab_api::guest::AGENT_PORT).await {
            Ok(agent) => break agent,
            Err(_)
                if tokio::time::Instant::now() < deadline
                    && d.rt().instances.get(&instance).is_some_and(|i| {
                        i.status.state == ownlab_api::status::InstanceState::Running
                    }) =>
            {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(e) => {
                return Err(ApiError::conflict(format!(
                    "cannot reach the guest agent of {instance}: {e:#}"
                )));
            }
        }
    };
    let mut env = Vec::new();
    if q.tty {
        env.push("TERM=xterm-256color".to_owned());
    }
    let request = serde_json::to_string(&AgentRequest::Exec {
        argv,
        env,
        tty: q.tty,
    })
    .map_err(anyhow::Error::from)?;
    agent
        .write_all(format!("{request}\n").as_bytes())
        .await
        .map_err(anyhow::Error::from)?;
    Ok(agent)
}

pub(super) async fn console(
    State(d): D,
    Path((project, wname)): Path<(String, String)>,
    req: Request,
) -> R<Response> {
    let hub = console_hub(&d, &project, &wname)?;
    tokio::spawn(async move {
        let Ok(upgraded) = hyper::upgrade::on(req).await else {
            return;
        };
        let (output, input) = Framed::new(TokioIo::new(upgraded), BytesCodec::new()).split();
        let input = input.scan((), |(), r| std::future::ready(r.ok().map(Into::into)));
        bridge_console(&hub, input, output).await;
    });
    Ok(switching("ownlab-console"))
}

/// Connect a client to a console until either goes away.
pub(crate) async fn bridge_console(
    hub: &ConsoleHub,
    input: impl Stream<Item = Bytes>,
    output: impl Sink<Bytes>,
) {
    use tokio::sync::broadcast::error::RecvError;
    let mut from_guest = hub.output.subscribe();
    let to_client = async {
        let mut output = std::pin::pin!(output);
        loop {
            match from_guest.recv().await {
                Ok(data) => {
                    if output.send(data).await.is_err() {
                        break;
                    }
                }
                // A slow client misses some output but stays attached.
                Err(RecvError::Lagged(_)) => {}
                Err(RecvError::Closed) => {
                    let _ = output.close().await;
                    break;
                }
            }
        }
    };
    let to_guest = async {
        let mut input = std::pin::pin!(input);
        while let Some(data) = input.next().await {
            if hub.input.send(data).await.is_err() {
                break;
            }
        }
    };
    tokio::select! {
        () = to_client => {}
        () = to_guest => {}
    }
}

/// The serial console of a VM's running instance.
pub(crate) fn console_hub(d: &Daemon, project: &str, wname: &str) -> R<ConsoleHub> {
    let (project, wname) = (name(project)?, name(wname)?);
    let rec = load_workload(d, &project, &wname)?;
    if rec.spec.kind == WorkloadKind::Container {
        return Err(ApiError::bad(
            "containers have no interactive console; use `ownlab exec NAME -- sh`",
        ));
    }
    let (instance, _) = pick_instance(d, &project, &wname, None)
        .ok_or_else(|| ApiError::conflict("no instances"))?;
    d.rt()
        .instances
        .get(&instance)
        .and_then(|i| i.console.clone())
        .ok_or_else(|| ApiError::conflict(format!("instance {instance} is not running")))
}
