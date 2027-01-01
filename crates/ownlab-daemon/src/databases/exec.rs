//! Running the server's own tools in its guest, as `ownlab exec` does,
//! with stdin and stdout streamed to and from the host.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use ownlab_api::guest::{AGENT_PORT, AgentRequest, frame};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::daemon::Daemon;

/// What a command left behind besides its stdout.
#[derive(Debug)]
pub struct Exited {
    pub code: i32,
    /// The end of its stderr.
    pub stderr: String,
}

impl Exited {
    /// Fail unless it exited with 0.
    pub fn ok(self, what: &str) -> Result<Self> {
        if self.code == 0 {
            return Ok(self);
        }
        let err = self.stderr.trim();
        if err.is_empty() {
            bail!("{what} exited with code {}", self.code);
        }
        bail!("{what} exited with code {}: {err}", self.code);
    }
}

/// Most of stderr kept.
const STDERR_KEEP: usize = 64 * 1024;

/// Run `argv` in `instance` with `env` added, feeding it `stdin` (or
/// nothing) and copying its stdout to `stdout`.
pub async fn run(
    d: &Daemon,
    instance: &str,
    argv: &[&str],
    env: &[(&str, &str)],
    stdin: Option<&mut (dyn AsyncRead + Unpin + Send)>,
    stdout: &mut (dyn AsyncWrite + Unpin + Send),
) -> Result<Exited> {
    let socket = d.cfg.instance_dir(instance).join("vsock.sock");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let agent = loop {
        match ownlab_vmm::vsock_connect(&socket, AGENT_PORT).await {
            Ok(a) => break a,
            Err(_) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Err(e) => {
                return Err(e).with_context(|| format!("reaching the guest agent of {instance}"));
            }
        }
    };
    let request = serde_json::to_string(&AgentRequest::Exec {
        argv: argv.iter().map(|s| (*s).to_owned()).collect(),
        env: env.iter().map(|(k, v)| format!("{k}={v}")).collect(),
        tty: false,
    })?;
    let (mut r, mut w) = agent.into_split();
    w.write_all(format!("{request}\n").as_bytes()).await?;

    // The write half stays open until the command exits (it is only
    // dropped with this function): the guest's vsock may not keep a
    // half-closed connection.
    let feed = async {
        if let Some(stdin) = stdin {
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                // Without the rest, the command would wait for ever, or
                // take what it has for all of it.
                let n = stdin.read(&mut buf).await.context("reading the input")?;
                if n == 0 {
                    break;
                }
                let data = frame::encode(frame::STDIN, &buf[..n]);
                // A command that exits without reading all of its input
                // closes the stream; its exit code still follows.
                if let Err(e) = w.write_all(&data).await {
                    tracing::debug!(instance, "sending input to the guest: {e}");
                    return Ok(());
                }
            }
        }
        if let Err(e) = w.write_all(&frame::encode(frame::STDIN_EOF, &[])).await {
            tracing::debug!(instance, "ending the input of the guest: {e}");
        }
        anyhow::Ok(())
    };

    let drain = async {
        let mut stderr: Vec<u8> = Vec::new();
        loop {
            let (kind, payload) = frame::read_async(&mut r)
                .await
                .context("reading from the guest agent")?;
            match kind {
                frame::STDOUT => stdout.write_all(&payload).await?,
                frame::STDERR | frame::ERROR => {
                    stderr.extend_from_slice(&payload);
                    if stderr.len() > STDERR_KEEP {
                        stderr.drain(..stderr.len() - STDERR_KEEP);
                    }
                }
                frame::EXIT => {
                    stdout.flush().await?;
                    return anyhow::Ok(Exited {
                        code: frame::exit_code(&payload),
                        stderr: String::from_utf8_lossy(&stderr).into_owned(),
                    });
                }
                _ => {}
            }
        }
    };

    tokio::pin!(feed, drain);
    let mut fed = false;
    loop {
        tokio::select! {
            r = &mut feed, if !fed => {
                fed = true;
                r?;
            }
            r = &mut drain => return r,
        }
    }
}

/// Run `argv` and return its stdout as text.
pub async fn output(
    d: &Daemon,
    instance: &str,
    argv: &[&str],
    env: &[(&str, &str)],
) -> Result<String> {
    let mut out = Vec::new();
    run(d, instance, argv, env, None, &mut out)
        .await?
        .ok(argv[0])?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncBufReadExt as _, BufReader};

    use super::*;

    /// A backup on a failing disk, say.
    struct Unreadable(usize);

    impl AsyncRead for Unreadable {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(if self.0 == 0 {
                Err(std::io::Error::other("bad sector"))
            } else {
                self.0 -= 1;
                buf.put_slice(b"some");
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn input_that_cant_be_read_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let d = crate::inner::test_daemon(dir.path());
        let instance = d.cfg.instance_dir("db-1");
        std::fs::create_dir_all(&instance).unwrap();
        let socket = tokio::net::UnixListener::bind(instance.join("vsock.sock")).unwrap();
        // A guest whose command waits for the end of its input.
        let guest = tokio::spawn(async move {
            let (mut stream, _) = socket.accept().await.unwrap();
            let mut lines = BufReader::new(&mut stream);
            lines.read_line(&mut String::new()).await.unwrap();
            lines.get_mut().write_all(b"OK 1\n").await.unwrap();
            let _ = tokio::io::copy(&mut lines, &mut tokio::io::sink()).await;
        });
        let (mut input, mut out) = (Unreadable(3), Vec::new());
        let run = run(&d, "db-1", &["x"], &[], Some(&mut input), &mut out);
        let r = tokio::time::timeout(Duration::from_secs(20), run).await;
        let e = r.expect("it doesn't wait").unwrap_err();
        assert!(format!("{e:#}").contains("bad sector"), "{e:#}");
        guest.await.unwrap();
    }
}
