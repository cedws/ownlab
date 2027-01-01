//! vsock agent: `exec` and graceful `stop`.
//!
//! Each connection starts with one JSON line ([`AgentRequest`]). For `exec`
//! the connection then carries [`frame`]s in both directions.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use ownlab_api::guest::{AGENT_PORT, AgentRequest, frame};
use rustix::process::Signal;
use vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockListener, VsockStream};

use crate::{Guest, log};

pub fn start(guest: Arc<Guest>) {
    std::thread::Builder::new()
        .name("agent".into())
        .spawn(move || {
            if let Err(e) = serve(&guest) {
                log!("agent stopped: {e:#}");
            }
        })
        .expect("spawning agent thread");
}

fn serve(guest: &Arc<Guest>) -> Result<()> {
    let listener = VsockListener::bind_with_cid_port(VMADDR_CID_ANY, AGENT_PORT)
        .context("binding vsock agent port")?;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        // Only for the host: with a kernel that has a vsock loopback, any
        // program in here could have others run as root.
        if !stream
            .peer_addr()
            .is_ok_and(|peer| peer.cid() == VMADDR_CID_HOST)
        {
            continue;
        }
        let guest = Arc::clone(guest);
        std::thread::spawn(move || {
            if let Err(e) = handle(&guest, stream) {
                log!("agent connection: {e:#}");
            }
        });
    }
    Ok(())
}

fn handle(guest: &Arc<Guest>, stream: VsockStream) -> Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    match serde_json::from_str::<AgentRequest>(&line).context("bad request")? {
        AgentRequest::Stop => {
            stop(guest);
            let mut s = stream;
            s.write_all(b"ok\n")?;
            Ok(())
        }
        AgentRequest::Exec { argv, env, tty } => exec(guest, reader, &stream, &argv, &env, tty),
        AgentRequest::Adopt {
            identity,
            time,
            entropy,
        } => {
            let done = crate::adopt::adopt(guest, identity, time, &entropy);
            answer(stream, done)
        }
        AgentRequest::Grow { serial, size } => {
            let done = crate::boot::grow_volume(&guest.config, &serial, size);
            answer(stream, done)
        }
        AgentRequest::Forward { path } => forward(reader, stream, &path),
    }
}

/// Say `ok`, or in one line what went wrong.
fn answer(mut stream: VsockStream, done: Result<()>) -> Result<()> {
    let answer = match done {
        Ok(()) => "ok".to_owned(),
        Err(e) => format!("{e:#}").replace('\n', " "),
    };
    stream.write_all(format!("{answer}\n").as_bytes())?;
    Ok(())
}

/// How long a forwarded connection waits for its guest socket to appear
/// (an engine that is still starting) before giving up.
const FORWARD_WAIT: Duration = Duration::from_secs(30);

/// Connect to a guest Unix socket, waiting while it doesn't exist yet or
/// nothing listens on it, so clients that connect while the workload is
/// starting are served once it's up instead of being reset.
fn connect_waiting(path: &str) -> Result<std::os::unix::net::UnixStream> {
    let deadline = Instant::now() + FORWARD_WAIT;
    loop {
        match std::os::unix::net::UnixStream::connect(path) {
            Ok(s) => return Ok(s),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e).with_context(|| format!("connecting to {path}")),
        }
    }
}

/// Splice the connection to a Unix socket in the guest.
fn forward(reader: BufReader<VsockStream>, stream: VsockStream, path: &str) -> Result<()> {
    let unix = connect_waiting(path)?;
    // Anything the daemon sent after the request line is already buffered.
    let buffered = reader.buffer().to_vec();
    let mut vsock_in = reader.into_inner();
    let mut unix_out = unix.try_clone()?;
    let to_guest = std::thread::spawn(move || {
        let r = unix_out
            .write_all(&buffered)
            .and_then(|()| std::io::copy(&mut vsock_in, &mut unix_out));
        let _ = unix_out.shutdown(std::net::Shutdown::Write);
        r
    });
    let mut unix_in = unix;
    let mut vsock_out = stream;
    let r = std::io::copy(&mut unix_in, &mut vsock_out);
    let _ = vsock_out.shutdown(std::net::Shutdown::Write);
    let _ = to_guest.join();
    r?;
    Ok(())
}

/// Stop the workload ([`terminate`]), now or as soon as it has started. The
/// main thread notices the exit and powers off.
fn stop(guest: &Guest) {
    let pid = guest.main.lock().expect("lock").stop();
    let Some(pid) = pid else {
        log!("stop requested before the workload started");
        return;
    };
    terminate(guest, pid);
}

/// `SIGTERM` the workload, then `SIGKILL` it after the stop timeout.
pub(crate) fn terminate(guest: &Guest, pid: rustix::process::Pid) {
    log!("stop requested");
    let _ = rustix::process::kill_process(pid, Signal::TERM);
    let grace = Duration::from_secs(guest.config.stop_timeout_secs);
    std::thread::spawn(move || {
        std::thread::sleep(grace);
        let _ = rustix::process::kill_process(pid, Signal::KILL);
    });
}

type Writer = Arc<Mutex<VsockStream>>;

fn send(w: &Writer, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    w.lock()
        .expect("writer lock")
        .write_all(&frame::encode(kind, payload))
}

/// Pass what comes from `src` on to the client as `kind` frames.
fn pump_output(
    mut src: impl Read + AsFd + Send + 'static,
    w: Writer,
    kind: u8,
    exited: Arc<OnceLock<Instant>>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        // It also ends if the client is gone, or with EIO, which is how a
        // pty master reports a closed slave.
        let _ = crate::output::pass_on(&mut src, &exited, |data| send(&w, kind, data));
    })
}

enum Input {
    Pipe(std::process::ChildStdin),
    Pty(std::fs::File),
}

fn exec(
    guest: &Arc<Guest>,
    mut reader: BufReader<VsockStream>,
    stream: &VsockStream,
    argv: &[String],
    extra_env: &[String],
    tty: bool,
) -> Result<()> {
    let writer: Writer = Arc::new(Mutex::new(stream.try_clone()?));
    let Some(program) = argv.first() else {
        send(&writer, frame::ERROR, b"empty command")?;
        return finish(&writer, stream, 127, || read_out(&mut reader));
    };

    let mut cmd = Command::new(program);
    let mut env = crate::env_pairs(&guest.config.env);
    env.extend(crate::env_pairs(extra_env));
    if tty && !env.iter().any(|(k, _)| k == "TERM") {
        env.push(("TERM".into(), "xterm-256color".into()));
    }
    let workdir = if guest.config.workdir.is_empty() {
        "/"
    } else {
        &guest.config.workdir
    };
    cmd.args(&argv[1..])
        .env_clear()
        .envs(env)
        .current_dir(workdir);
    crate::user::apply(&mut cmd, guest.uid, guest.gid);

    let exited_at = Arc::new(OnceLock::new());
    let mut outputs = Vec::new();
    let mut master = None;

    if tty {
        let (m, slave) = open_pty()?;
        cmd.stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave));
        // SAFETY: setsid and TIOCSCTTY are async-signal-safe raw syscalls.
        unsafe {
            cmd.pre_exec(|| {
                rustix::process::setsid()?;
                rustix::process::ioctl_tiocsctty(std::io::stdin())?;
                Ok(())
            });
        }
        master = Some(m);
    } else {
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
    }

    let spawned = guest.reaper.spawn(&mut cmd);
    // Drop the parent's copies of the pty slave so EOF/EIO is seen on exit.
    drop(cmd);
    let spawned = match spawned {
        Ok(v) => v,
        Err(e) => {
            send(&writer, frame::ERROR, format!("{program}: {e}").as_bytes())?;
            let code: i32 = if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            };
            return finish(&writer, stream, code, || read_out(&mut reader));
        }
    };
    let exited = spawned.exited;

    let input = if let Some(m) = &master {
        outputs.push(pump_output(
            std::fs::File::from(m.try_clone()?),
            Arc::clone(&writer),
            frame::STDOUT,
            Arc::clone(&exited_at),
        ));
        Some(Input::Pty(m.try_clone()?.into()))
    } else {
        if let Some(out) = spawned.stdout {
            let writer = Arc::clone(&writer);
            outputs.push(pump_output(
                out,
                writer,
                frame::STDOUT,
                Arc::clone(&exited_at),
            ));
        }
        if let Some(err) = spawned.stderr {
            let writer = Arc::clone(&writer);
            outputs.push(pump_output(
                err,
                writer,
                frame::STDERR,
                Arc::clone(&exited_at),
            ));
        }
        spawned.stdin.map(Input::Pipe)
    };

    // Client -> process.
    let client = std::thread::spawn(move || {
        let mut input = input;
        while let Ok((kind, payload)) = frame::read(&mut reader) {
            match (kind, &mut input) {
                (frame::STDIN, Some(Input::Pipe(p))) => {
                    if p.write_all(&payload).is_err() {
                        input = None;
                    }
                }
                (frame::STDIN, Some(Input::Pty(m))) => {
                    let _ = m.write_all(&payload);
                }
                (frame::STDIN_EOF, Some(Input::Pipe(_))) => input = None,
                (frame::RESIZE, Some(Input::Pty(m))) if payload.len() == 4 => {
                    let ws = rustix::termios::Winsize {
                        ws_row: u16::from_be_bytes([payload[0], payload[1]]),
                        ws_col: u16::from_be_bytes([payload[2], payload[3]]),
                        ws_xpixel: 0,
                        ws_ypixel: 0,
                    };
                    let _ = rustix::termios::tcsetwinsize(m.as_fd(), ws);
                }
                _ => {}
            }
        }
    });

    let code = exited.recv().unwrap_or(255);
    // The exit code is the last that the client reads.
    let _ = exited_at.set(Instant::now());
    for output in outputs {
        let _ = output.join();
    }
    drop(master);
    finish(&writer, stream, code, || drop(client.join()))
}

/// Send the exit code, and wait for the client to go.
///
/// Once both directions are closed the VMM gives the client two seconds to
/// take what is left, and throws the rest away.
fn finish(w: &Writer, stream: &VsockStream, code: i32, client_gone: impl FnOnce()) -> Result<()> {
    send(w, frame::EXIT, &code.to_be_bytes())?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    client_gone();
    Ok(())
}

/// Read until the client is gone.
fn read_out(reader: &mut impl Read) {
    let _ = std::io::copy(reader, &mut std::io::sink());
}

fn open_pty() -> Result<(OwnedFd, OwnedFd)> {
    use rustix::fs::{Mode, OFlags};
    use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    let slave = rustix::fs::open(
        name.as_c_str(),
        OFlags::RDWR | OFlags::NOCTTY,
        Mode::empty(),
    )?;
    Ok((master, slave))
}
