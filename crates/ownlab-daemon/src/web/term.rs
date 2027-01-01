//! Terminals over web sockets: a shell (or any command) in a container, and
//! a VM's serial console.
//!
//! - `exec`: binary messages carry the guest agent's frames
//!   ([`ownlab_api::guest::frame`]) unchanged, both ways; the browser
//!   reassembles the frames the agent sends.
//! - `console`: binary messages carry the serial console's bytes.

use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::stream::SplitStream;
use futures_util::{SinkExt as _, Stream, StreamExt as _};
use ownlab_api::api::ExecParams;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::api::routes::{Api, write};
use crate::daemon::Daemon;

pub fn routes() -> Api {
    let p = "/v1/projects/{project}/workloads/{name}";
    Api::default()
        .route(
            Method::GET,
            &format!("{p}/exec/ws"),
            write("exec_ws", "Run a command in an instance, over a web socket")
                .status(StatusCode::SWITCHING_PROTOCOLS),
            exec,
        )
        .route(
            Method::GET,
            &format!("{p}/console/ws"),
            write("console_ws", "A VM's serial console, over a web socket")
                .status(StatusCode::SWITCHING_PROTOCOLS),
            console,
        )
}

async fn exec(
    State(d): State<Arc<Daemon>>,
    Path((project, name)): Path<(String, String)>,
    Query(q): Query<ExecParams>,
    ws: WebSocketUpgrade,
) -> Response {
    let (agent, in_use) = match crate::api::open_exec(&d, &project, &name, &q).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    ws.on_upgrade(move |socket| async move {
        bridge_exec(socket, agent).await;
        drop(in_use);
    })
}

/// What a browser sends, until it closes the socket.
fn input(rx: SplitStream<WebSocket>) -> impl Stream<Item = Bytes> {
    rx.scan((), |(), msg| {
        std::future::ready(match msg {
            Ok(Message::Binary(b)) => Some(Some(b)),
            Ok(Message::Text(t)) => Some(Some(t.into())),
            Ok(Message::Close(_)) | Err(_) => None,
            Ok(_) => Some(None),
        })
    })
    .filter_map(std::future::ready)
}

async fn bridge_exec(socket: WebSocket, agent: tokio::net::UnixStream) {
    let (mut tx, rx) = socket.split();
    let mut rx = std::pin::pin!(input(rx));
    let (mut ar, mut aw) = agent.into_split();
    let out = tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match ar.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx
                        .send(Message::Binary(Bytes::copy_from_slice(&buf[..n])))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = tx.send(Message::Close(None)).await;
    });
    while let Some(data) = rx.next().await {
        if aw.write_all(&data).await.is_err() {
            break;
        }
    }
    // The agent sees the end of input; the process gets EOF or SIGHUP.
    let _ = aw.shutdown().await;
    let _ = out.await;
}

async fn console(
    State(d): State<Arc<Daemon>>,
    Path((project, name)): Path<(String, String)>,
    ws: WebSocketUpgrade,
) -> Response {
    let (hub, in_use) = match crate::api::console_hub(&d, &project, &name).await {
        Ok(h) => h,
        Err(e) => return e.into_response(),
    };
    ws.on_upgrade(move |socket| async move {
        let (output, rx) = socket.split();
        let output =
            output.with(|data| std::future::ready(Ok::<_, axum::Error>(Message::Binary(data))));
        crate::api::bridge_console(&hub, input(rx), output).await;
        drop(in_use);
    })
}
