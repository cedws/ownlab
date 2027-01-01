//! Talking to a VMM through the files it makes.
//!
//! A VMM that its guest has taken over can put anything in its directory.
//! What the daemon opens there is opened as what it should be, so that a
//! symlink doesn't have the daemon talk to another VM, or itself, instead;
//! and what it reads from there has a limit.

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::path::Path;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll, ready};

use anyhow::{Context, Result};
use http::{Method, StatusCode};
use http_body_util::{BodyExt as _, Limited};
use rustix::fs::{FileType, Mode, OFlags};
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::UnixStream;

/// The longest answer read. They are a few kilobytes.
const MAX_ANSWER: usize = 4 << 20;

/// Connect to a socket a VMM listens on, which must be one and not a link.
pub async fn connect(socket: &Path) -> io::Result<UnixStream> {
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::open(socket, flags, Mode::empty())?;
    if FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) != FileType::Socket {
        return Err(io::Error::other("not a socket"));
    }
    UnixStream::connect(format!("/proc/self/fd/{}", fd.as_raw_fd())).await
}

/// Open a file a VMM writes, which must be one and not a link.
pub(crate) fn open_output(path: &Path) -> io::Result<tokio::fs::File> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = rustix::fs::open(path, flags, Mode::empty())?;
    if FileType::from_raw_mode(rustix::fs::fstat(&fd)?.st_mode) != FileType::RegularFile {
        return Err(io::Error::other("not a regular file"));
    }
    Ok(std::fs::File::from(fd).into())
}

/// Send a request, and `fds` along with it.
pub(crate) async fn request(
    socket: &Path,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
    fds: Vec<OwnedFd>,
) -> Result<(StatusCode, Vec<u8>)> {
    let stream = connect(socket)
        .await
        .with_context(|| format!("connecting to {}", socket.display()))?;
    let request = ownlab_client::unix::json_request(method, path, body)?;
    let stream = WithFds {
        stream,
        fds: fds.into(),
    };
    let answer = ownlab_client::unix::send_on(stream, request).await?;
    let status = answer.status();
    let body = Limited::new(answer.into_body(), MAX_ANSWER).collect().await;
    let body = body.map_err(|e| anyhow::anyhow!("reading the answer: {e}"))?;
    Ok((status, body.to_bytes().to_vec()))
}

/// A connection whose first bytes carry file descriptors.
struct WithFds {
    stream: UnixStream,
    fds: VecDeque<OwnedFd>,
}

/// The most Linux lets one message carry.
const MAX_FDS: usize = 253;

fn send_with(stream: &UnixStream, data: &[u8], fds: &VecDeque<OwnedFd>) -> io::Result<usize> {
    let fds: Vec<_> = fds.iter().map(|fd| fd.as_fd()).collect();
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(MAX_FDS))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("too many file descriptors"));
    }
    let flags = SendFlags::DONTWAIT | SendFlags::NOSIGNAL;
    Ok(rustix::net::sendmsg(
        stream,
        &[IoSlice::new(data)],
        &mut control,
        flags,
    )?)
}

impl AsyncWrite for WithFds {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        while !self.fds.is_empty() {
            ready!(self.stream.poll_write_ready(cx))?;
            let sent = self.stream.try_io(Interest::WRITABLE, || {
                send_with(&self.stream, data, &self.fds)
            });
            match sent {
                // Not writable after all: wait until it is.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Ok(n) => {
                    self.fds.clear();
                    return Poll::Ready(Ok(n));
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncRead for WithFds {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn links_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let (socket, link) = (dir.path().join("other.sock"), dir.path().join("api.sock"));
        let _listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::os::unix::fs::symlink(&socket, &link).unwrap();
        assert!(connect(&socket).await.is_ok());
        assert!(connect(&link).await.is_err());

        let (file, link) = (dir.path().join("secret"), dir.path().join("events.json"));
        std::fs::write(&file, "x").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(open_output(&file).is_ok());
        assert!(open_output(&link).is_err());
        assert!(open_output(&socket).is_err());
    }

    /// As cloud-hypervisor does: the descriptors come with the request.
    #[tokio::test]
    async fn descriptors_go_along_with_a_request() {
        use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags};
        use std::io::{Read as _, Write as _};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut data = [0; 4096];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            let mut iov = [io::IoSliceMut::new(&mut data)];
            let flags = RecvFlags::empty();
            rustix::net::recvmsg(&stream, &mut iov, &mut control, flags).unwrap();
            let mut texts = Vec::new();
            for message in control.drain() {
                let RecvAncillaryMessage::ScmRights(fds) = message else {
                    continue;
                };
                for fd in fds {
                    let mut text = String::new();
                    std::fs::File::from(fd).read_to_string(&mut text).unwrap();
                    texts.push(text);
                }
            }
            stream.write_all(b"HTTP/1.1 204 \r\n\r\n").unwrap();
            texts
        });
        let fds = ["a", "b"].map(|name| {
            let file = dir.path().join(name);
            std::fs::write(&file, name).unwrap();
            std::fs::File::open(&file).unwrap().into()
        });
        let (method, body) = (Method::PUT, Some(b"{}".to_vec()));
        let (status, _) = request(&path, method, "/x", body, fds.into())
            .await
            .unwrap();
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(server.join().unwrap(), ["a", "b"]);
    }
}
