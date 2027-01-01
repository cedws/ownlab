//! HTTP servers that instances connect to, with a limit on how many
//! connections each instance and project may hold: every one of them takes a
//! file descriptor of the daemon's.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Router;
use axum::extract::Request;
use axum::extract::connect_info::{ConnectInfo, Connected};
use axum::middleware::Next;
use axum::serve::{IncomingStream, Listener};
use ownlab_net::limit::{Limiter, Limits, Owners, Slot};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// Clients keep a few connections open and use them again.
const CONNECTIONS: Limits = Limits {
    total: 4096,
    per_project: 1024,
    per_client: 256,
};

/// Serve `router` on `tcp`. Its handlers get the client's address as
/// [`ConnectInfo<SocketAddr>`].
pub async fn serve(tcp: TcpListener, router: Router, owners: &Owners) -> io::Result<()> {
    serve_within(tcp, router, owners, CONNECTIONS).await
}

async fn serve_within(
    tcp: TcpListener,
    router: Router,
    owners: &Owners,
    limits: Limits,
) -> io::Result<()> {
    let listener = Limited {
        tcp,
        limiter: Limiter::new(owners, limits),
    };
    let router = router.layer(axum::middleware::from_fn(address));
    let service = router.into_make_service_with_connect_info::<Peer>();
    axum::serve(listener, service).await
}

/// The address, for handlers that know nothing of [`Peer`].
async fn address(
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    mut request: Request,
    next: Next,
) -> axum::response::Response {
    request.extensions_mut().insert(ConnectInfo(peer));
    next.run(request).await
}

#[derive(Debug, Clone, Copy)]
struct Peer(SocketAddr);

impl Connected<IncomingStream<'_, Limited>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Limited>) -> Self {
        Self(*stream.remote_addr())
    }
}

struct Limited {
    tcp: TcpListener,
    limiter: Arc<Limiter>,
}

impl Listener for Limited {
    type Io = Counted;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Counted, SocketAddr) {
        loop {
            // Backs off when it fails.
            let (tcp, peer) = Listener::accept(&mut self.tcp).await;
            if let Some(slot) = self.limiter.acquire(peer.ip()) {
                return (Counted { tcp, _slot: slot }, peer);
            }
            tracing::debug!(%peer, "too many connections");
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

/// A connection that counts until it is closed.
struct Counted {
    tcp: TcpStream,
    _slot: Slot,
}

impl AsyncRead for Counted {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for Counted {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// What a request on a new connection is answered, if it is, and the
    /// connection.
    async fn get(to: SocketAddr) -> (String, TcpStream) {
        let mut tcp = TcpStream::connect(to).await.unwrap();
        let _ = tcp.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await;
        let mut buf = [0; 1024];
        let n = tcp.read(&mut buf).await.unwrap_or(0);
        (String::from_utf8_lossy(&buf[..n]).into_owned(), tcp)
    }

    #[tokio::test]
    async fn connections_past_the_limit_are_closed() {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = tcp.local_addr().unwrap();
        let handler = async |ConnectInfo(peer): ConnectInfo<SocketAddr>| peer.ip().to_string();
        let router = Router::new().fallback(handler);
        let limits = Limits {
            total: 9,
            per_project: 9,
            per_client: 2,
        };
        tokio::spawn(async move { serve_within(tcp, router, &Owners::default(), limits).await });
        let (first, a) = get(to).await;
        assert!(first.ends_with("127.0.0.1"), "{first}");
        let (second, _b) = get(to).await;
        assert!(second.starts_with("HTTP/1.1 200"), "{second}");
        assert_eq!(get(to).await.0, "");
        // One that is closed makes room, once the server has seen it.
        drop(a);
        for _ in 0..100 {
            if !get(to).await.0.is_empty() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        panic!("still refused");
    }
}
