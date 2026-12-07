//! Interactive sessions: `exec` (framed) and `console` (raw bytes).

use std::io::Write;

use anyhow::{Result, bail};
use ownlab_api::guest::frame;
use rustix::termios::{OptionalActions, Termios, tcgetattr, tcgetwinsize, tcsetattr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Puts the terminal in raw mode until dropped.
struct RawMode {
    saved: Termios,
}

impl RawMode {
    fn enable() -> Result<Self> {
        let stdin = std::io::stdin();
        let saved = tcgetattr(&stdin)?;
        let mut raw = saved.clone();
        raw.make_raw();
        tcsetattr(&stdin, OptionalActions::Now, &raw)?;
        Ok(Self { saved })
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = tcsetattr(std::io::stdin(), OptionalActions::Now, &self.saved);
    }
}

fn winsize_frame() -> Option<Vec<u8>> {
    let ws = tcgetwinsize(std::io::stdout()).ok()?;
    let mut payload = ws.ws_row.to_be_bytes().to_vec();
    payload.extend_from_slice(&ws.ws_col.to_be_bytes());
    Some(frame::encode(frame::RESIZE, &payload))
}

/// Run an exec session; returns the remote exit code.
pub async fn exec_session<S>(io: S, tty: bool) -> Result<u8>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut r, mut w) = tokio::io::split(io);
    let _raw = if tty { Some(RawMode::enable()?) } else { None };

    // All writes go through one task.
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(32);
    let writer = tokio::spawn(async move {
        while let Some(buf) = rx.recv().await {
            if w.write_all(&buf).await.is_err() {
                break;
            }
        }
    });
    if tty {
        if let Some(f) = winsize_frame() {
            let _ = tx.send(f).await;
        }
        let tx = tx.clone();
        tokio::spawn(async move {
            let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
            else {
                return;
            };
            while sig.recv().await.is_some() {
                if let Some(f) = winsize_frame()
                    && tx.send(f).await.is_err()
                {
                    break;
                }
            }
        });
    }
    let stdin_tx = tx.clone();
    tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = vec![0u8; 4096];
        loop {
            match stdin.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = stdin_tx.send(frame::encode(frame::STDIN_EOF, &[])).await;
                    break;
                }
                Ok(n) => {
                    if stdin_tx
                        .send(frame::encode(frame::STDIN, &buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });
    drop(tx);

    let mut code = None;
    loop {
        let mut header = [0u8; 5];
        if r.read_exact(&mut header).await.is_err() {
            break;
        }
        let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        let mut payload = vec![0u8; len];
        r.read_exact(&mut payload).await?;
        match header[0] {
            frame::STDOUT => {
                let mut out = std::io::stdout().lock();
                out.write_all(&payload)?;
                out.flush()?;
            }
            frame::STDERR => {
                let mut err = std::io::stderr().lock();
                err.write_all(&payload)?;
                err.flush()?;
            }
            frame::ERROR => {
                eprint!(
                    "ownlab: {}{}",
                    String::from_utf8_lossy(&payload),
                    if tty { "\r\n" } else { "\n" }
                );
            }
            frame::EXIT if payload.len() == 4 => {
                code = Some(i32::from_be_bytes([
                    payload[0], payload[1], payload[2], payload[3],
                ]));
                break;
            }
            _ => {}
        }
    }
    writer.abort();
    match code {
        Some(c) => Ok(u8::try_from(c.clamp(0, 255)).unwrap_or(1)),
        None => bail!("connection to the instance was lost"),
    }
}

/// Attach to a serial console. Ctrl-] detaches.
pub async fn console_session<S>(io: S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let (mut r, mut w) = tokio::io::split(io);
    let raw = RawMode::enable()?;
    let output = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            match r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let mut out = std::io::stdout().lock();
                    if out.write_all(&buf[..n]).and_then(|()| out.flush()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut stdin = tokio::io::stdin();
    let mut buf = vec![0u8; 1024];
    loop {
        tokio::select! {
            n = stdin.read(&mut buf) => {
                let n = match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                // Ctrl-] (0x1d) detaches.
                if let Some(pos) = buf[..n].iter().position(|b| *b == 0x1d) {
                    let _ = w.write_all(&buf[..pos]).await;
                    break;
                }
                if w.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            () = async { while !output.is_finished() { tokio::time::sleep(std::time::Duration::from_millis(100)).await } } => break,
        }
    }
    output.abort();
    drop(raw);
    eprintln!("\r\ndetached");
    Ok(())
}
