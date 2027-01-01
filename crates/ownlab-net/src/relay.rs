//! Passing bytes on between two connections.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

/// How long a side may go on sending what nobody takes any more. Closing the
/// connection under it would make the kernel throw away what it hasn't
/// received yet, such as the answer that says why.
const LINGER: Duration = Duration::from_secs(5);

/// What is known about one side. Each is said once, and kept until asked for.
#[derive(Default)]
struct Side {
    /// All it sent has been read.
    ended: Notify,
    /// Reading from it or writing to it failed.
    gone: Notify,
}

impl Side {
    /// Nothing more comes from it, and it takes nothing more.
    async fn over(&self) {
        self.ended.notified().await;
        self.gone.notified().await;
        tokio::time::sleep(LINGER).await;
    }
}

/// Pass on what each side sends to the other, until both are done.
///
/// Unlike with [`tokio::io::copy_bidirectional`], a side that takes nothing
/// more is still heard out: a server may refuse an upload, say so, and close
/// the connection, all while the client is still sending. The model is
/// `proofs/Ownlab/Relay.lean`.
pub async fn relay<A, B>(a: &mut A, b: &mut B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (from_a, to_a) = tokio::io::split(a);
    let (from_b, to_b) = tokio::io::split(b);
    let (a, b) = (Side::default(), Side::default());
    tokio::select! {
        _ = async { tokio::join!(pass(from_a, to_b, &a, &b), pass(from_b, to_a, &b, &a)) } => {}
        () = a.over() => {}
        () = b.over() => {}
    }
}

async fn pass(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    sender: &Side,
    receiver: &Side,
) {
    let mut buf = vec![0; 16 * 1024];
    let mut refused = false;
    loop {
        match from.read(&mut buf).await {
            Ok(0) => break,
            Ok(_) if refused => {}
            Ok(n) => {
                let sent = async {
                    to.write_all(&buf[..n]).await?;
                    to.flush().await
                };
                if sent.await.is_err() {
                    refused = true;
                    receiver.gone.notify_one();
                }
            }
            Err(_) => {
                sender.gone.notify_one();
                break;
            }
        }
    }
    sender.ended.notify_one();
    if !refused && to.shutdown().await.is_err() {
        receiver.gone.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::{TcpListener, TcpStream, UnixStream};

    use super::*;

    async fn within<T>(f: impl Future<Output = T>) -> T {
        let limit = tokio::time::timeout(LINGER * 4, f);
        limit.await.expect("it ends")
    }

    async fn tcp() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        (c, l.accept().await.unwrap().0)
    }

    #[tokio::test]
    async fn everything_gets_through_both_ways() {
        let (client, mut a) = UnixStream::pair().unwrap();
        let (mut b, server) = tcp().await;
        let relay = tokio::spawn(async move { relay(&mut a, &mut b).await });
        let data = |seed: usize| -> Vec<u8> {
            let bytes = (0..3_000_000).map(|i| (i * seed % 251).to_le_bytes()[0]);
            bytes.collect()
        };
        let (up, down) = (data(7), data(13));
        let (mut cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = server.into_split();
        let (mut got_up, mut got_down) = (Vec::new(), Vec::new());
        within(async {
            tokio::join!(
                async {
                    cw.write_all(&up).await.unwrap();
                    cw.shutdown().await.unwrap();
                },
                async {
                    // It answers once it has all of it.
                    sr.read_to_end(&mut got_up).await.unwrap();
                    sw.write_all(&down).await.unwrap();
                    sw.shutdown().await.unwrap();
                },
                async { cr.read_to_end(&mut got_down).await.unwrap() },
            );
            relay.await.unwrap();
        })
        .await;
        assert!(got_up == up && got_down == down);
    }

    #[tokio::test]
    async fn a_side_that_takes_nothing_more_is_heard_out() {
        let (mut client, mut a) = UnixStream::pair().unwrap();
        let (mut b, server) = UnixStream::pair().unwrap();
        let relay = tokio::spawn(async move { relay(&mut a, &mut b).await });
        let server = server.into_std().unwrap();
        server.shutdown(std::net::Shutdown::Read).unwrap();
        let mut server = UnixStream::from_std(server).unwrap();
        client.write_all(b"much").await.unwrap();
        // The relay finds out that nobody takes it.
        tokio::time::sleep(Duration::from_millis(200)).await;
        server.write_all(b"too large").await.unwrap();
        drop(server);
        let mut answer = Vec::new();
        within(client.read_to_end(&mut answer)).await.unwrap();
        assert_eq!(answer, b"too large");
        // The client may go on for a while, but not for ever.
        within(relay).await.unwrap();
        assert!(client.write_all(b"more").await.is_err());
    }

    /// Like a web server that refuses an upload, closing the connection with
    /// some of it unread.
    #[tokio::test]
    async fn an_early_answer_gets_through() {
        for _ in 0..20 {
            let (mut client, mut a) = tcp().await;
            let (mut b, mut server) = tcp().await;
            tokio::spawn(async move { relay(&mut a, &mut b).await });
            tokio::spawn(async move {
                let mut some = [0; 10];
                server.read_exact(&mut some).await.unwrap();
                server.write_all(b"too large").await.unwrap();
                server.shutdown().await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            });
            let much = vec![0; 50_000];
            let mut sent = Ok(());
            for _ in 0..40 {
                sent = sent.and(client.write_all(&much).await);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            sent.unwrap();
            let mut answer = Vec::new();
            within(client.read_to_end(&mut answer)).await.unwrap();
            assert_eq!(answer, b"too large");
        }
    }

    #[tokio::test]
    async fn a_lost_connection_ends_the_other() {
        let (client, mut a) = tcp().await;
        let (mut b, mut server) = tcp().await;
        let relay = tokio::spawn(async move { relay(&mut a, &mut b).await });
        rustix::net::sockopt::set_socket_linger(&client, Some(Duration::ZERO)).unwrap();
        drop(client);
        assert_eq!(within(server.read(&mut [0; 8])).await.unwrap(), 0);
        within(relay).await.unwrap();
    }
}
