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
use futures_util::{SinkExt as _, StreamExt as _};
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

async fn bridge_exec(socket: WebSocket, agent: tokio::net::UnixStream) {
    let (mut tx, mut rx) = socket.split();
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
    while let Some(Ok(msg)) = rx.next().await {
        match msg {
            Message::Binary(b) => {
                if aw.write_all(&b).await.is_err() {
                    break;
                }
            }
            Message::Close(_) => break,
            _ => {}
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
        let (mut tx, mut rx) = socket.split();
        let mut output = hub.output.subscribe();
        let out = tokio::spawn(async move {
            loop {
                match output.recv().await {
                    Ok(data) => {
                        if tx.send(Message::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    // A slow client misses some output but stays attached.
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        let _ = tx.send(Message::Close(None)).await;
                        break;
                    }
                }
            }
        });
        while let Some(Ok(msg)) = rx.next().await {
            let data = match msg {
                Message::Binary(b) => b,
                Message::Text(t) => Bytes::copy_from_slice(t.as_bytes()),
                Message::Close(_) => break,
                _ => continue,
            };
            if hub.input.send(data).await.is_err() {
                break;
            }
        }
        out.abort();
    })
}
