//! Passing on what a program prints.

use std::io::{ErrorKind, Read, Result};
use std::os::fd::AsFd;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};

/// How long what a program leaves behind may still print after it exited.
const GRACE: Duration = Duration::from_secs(1);

/// How often to see whether the program has exited.
const LOOK: Duration = Duration::from_millis(250);

/// The most that a pipe or a terminal holds
/// (`/proc/sys/fs/pipe-max-size`).
const HELD: usize = 1 << 20;

/// Pass on what comes from `src` until it ends, or until all is that a
/// program had written by the time it `exited`. What it has left behind may
/// hold `src` open for ever, and go on writing to it.
///
/// However slow `send` is, nothing that the program itself wrote is left
/// out.
pub fn pass_on(
    src: &mut (impl Read + AsFd),
    exited: &OnceLock<Instant>,
    mut send: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let mut buf = [0u8; 16 * 1024];
    let mut late = 0;
    loop {
        // Looked up first: then nothing of the program's comes after what is
        // there now.
        let since = exited.get().map(Instant::elapsed);
        let wait = since.map_or(LOOK, |t| GRACE.saturating_sub(t));
        if !readable(src, wait)? {
            if since.is_some() {
                return Ok(());
            }
            continue;
        }
        if since.is_some_and(|t| t >= GRACE) && late >= HELD {
            return Ok(());
        }
        match src.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                if since.is_some() {
                    late += n;
                }
                send(&buf[..n])?;
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// Whether there is something to read, or an end, within `wait`.
fn readable(src: &impl AsFd, wait: Duration) -> Result<bool> {
    let until = Instant::now() + wait;
    loop {
        let left = until.saturating_duration_since(Instant::now());
        let left = Timespec::try_from(left).expect("a short time");
        match poll(&mut [PollFd::new(src, PollFlags::IN)], Some(&left)) {
            Err(rustix::io::Errno::INTR) => {}
            r => return Ok(r? > 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    /// What is passed on of what `script` prints, and how long that takes.
    fn run(script: &str, slow: Duration) -> (Vec<u8>, Duration) {
        let mut child = Command::new("sh")
            .args(["-c", script])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = child.stdout.take().unwrap();
        let exited = OnceLock::new();
        let mut got = Vec::new();
        let started = Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                // Or it is gone: the reaper's test takes any child.
                let _ = child.wait();
                exited.set(Instant::now()).unwrap();
            });
            pass_on(&mut out, &exited, |data| {
                std::thread::sleep(slow);
                got.extend_from_slice(data);
                Ok(())
            })
            .unwrap();
        });
        (got, started.elapsed())
    }

    /// The model is `proofs/Ownlab/Output.lean`.
    #[test]
    fn all_is_passed_on_however_slowly() {
        // Less than a pipe holds: the program has exited long before.
        let (got, took) = run("head -c 65536 /dev/zero", Duration::from_millis(600));
        assert!(took > GRACE);
        assert_eq!(got.len(), 65536);

        // Also if something it left behind holds the pipe open...
        let script = "sleep 20 & head -c 65536 /dev/zero; printf end";
        let (got, _) = run(script, Duration::from_millis(600));
        assert_eq!(got.len(), 65539);
        assert!(got.ends_with(b"end"));
    }

    /// ...for which nobody waits.
    #[test]
    fn what_is_left_behind_is_not_waited_for() {
        let (got, took) = run("sleep 20 & echo done", Duration::ZERO);
        assert_eq!(got, b"done\n");
        assert!(took < Duration::from_secs(10));
        let (got, took) = run("echo first; timeout 20 yes &", Duration::ZERO);
        assert!(got.starts_with(b"first\n"));
        assert!(took < Duration::from_secs(10));
    }
}
