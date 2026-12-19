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
                let n = stdin.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                w.write_all(&frame::encode(frame::STDIN, &buf[..n])).await?;
            }
        }
        w.write_all(&frame::encode(frame::STDIN_EOF, &[])).await?;
        anyhow::Ok(())
    };

    let drain = async {
        let mut stderr: Vec<u8> = Vec::new();
        loop {
            let mut hdr = [0u8; 5];
            r.read_exact(&mut hdr)
                .await
                .context("the guest agent closed the connection")?;
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut payload = vec![0u8; len];
            r.read_exact(&mut payload).await?;
            match hdr[0] {
                frame::STDOUT => stdout.write_all(&payload).await?,
                frame::STDERR | frame::ERROR => {
                    stderr.extend_from_slice(&payload);
                    if stderr.len() > STDERR_KEEP {
                        stderr.drain(..stderr.len() - STDERR_KEEP);
                    }
                }
                frame::EXIT if payload.len() == 4 => {
                    stdout.flush().await?;
                    return anyhow::Ok(Exited {
                        code: i32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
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
                // A command that exits without reading all of its input
                // closes the stream; its exit code still follows.
                if let Err(e) = r {
                    tracing::debug!(instance, "sending input to the guest: {e:#}");
                }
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
