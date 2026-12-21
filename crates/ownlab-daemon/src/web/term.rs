//! Terminals over web sockets: a shell (or any command) in a container, and
//! a VM's serial console.
//!
//! - `exec`: binary messages carry the guest agent's frames
//!   ([`ownlab_api::guest::frame`]) unchanged, both ways; the browser
//!   reassembles the frames the agent sends.
//! - `console`: binary messages carry the serial console's bytes.

use std::sync::Arc;

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use bytes::Bytes;
use futures_util::stream::SplitStream;
use futures_util::{SinkExt as _, Stream, StreamExt as _};
use ownlab_api::api::ExecParams;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::daemon::Daemon;

pub fn router(d: Arc<Daemon>) -> Router {
    let p = "/v1/projects/{project}/workloads/{name}";
    Router::new()
        .route(&format!("{p}/exec/ws"), get(exec))
        .route(&format!("{p}/console/ws"), get(console))
        .with_state(d)
}

async fn exec(
    State(d): State<Arc<Daemon>>,
    Path((project, name)): Path<(String, String)>,
    Query(q): Query<ExecParams>,
    ws: WebSocketUpgrade,
) -> Response {
    let agent = match crate::api::open_exec(&d, &project, &name, &q).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    ws.on_upgrade(move |socket| bridge_exec(socket, agent))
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
    let hub = match crate::api::console_hub(&d, &project, &name) {
        Ok(h) => h,
        Err(e) => return e.into_response(),
    };
    ws.on_upgrade(move |socket| async move {
        let (output, rx) = socket.split();
        let output =
            output.with(|data| std::future::ready(Ok::<_, axum::Error>(Message::Binary(data))));
        crate::api::bridge_console(&hub, input(rx), output).await;
    })
}
