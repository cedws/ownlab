//! Child reaping.
//!
//! As PID 1 we must reap every orphan, so one thread owns `wait()`. Code that
//! spawns a child and wants its exit status registers through
//! [`Reaper::spawn`], which holds the registry lock across spawn and
//! registration, so the reaper can never consume a status before it has a
//! listener.

use std::collections::HashMap;
use std::process::{ChildStderr, ChildStdin, ChildStdout, Command};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};

use rustix::process::{Pid, WaitOptions, WaitStatus};

#[derive(Debug, Clone)]
pub struct Reaper {
    waiters: Arc<Mutex<HashMap<i32, Sender<i32>>>>,
}

impl Reaper {
    pub fn start() -> Self {
        let waiters: Arc<Mutex<HashMap<i32, Sender<i32>>>> = Arc::default();
        let w = Arc::clone(&waiters);
        std::thread::Builder::new()
            .name("reaper".into())
            .spawn(move || reap_forever(&w))
            .expect("spawning reaper thread");
        Self { waiters }
    }

    /// Spawn `cmd` and return its PID, a channel that yields its exit
    /// code, and any piped stdio.
    pub fn spawn(&self, cmd: &mut Command) -> std::io::Result<Spawned> {
        let mut waiters = self.waiters.lock().expect("reaper lock");
        let mut child = cmd.spawn()?;
        let raw = i32::try_from(child.id()).expect("pid fits i32");
        let (tx, rx) = mpsc::channel();
        waiters.insert(raw, tx);
        Ok(Spawned {
            pid: Pid::from_raw(raw).expect("nonzero pid"),
            exited: rx,
            stdin: child.stdin.take(),
            stdout: child.stdout.take(),
            stderr: child.stderr.take(),
        })
        // `child` is dropped without waiting: the reaper owns that.
    }
}

/// A child registered with the reaper.
#[derive(Debug)]
pub struct Spawned {
    pub pid: Pid,
    pub exited: Receiver<i32>,
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
}

fn reap_forever(waiters: &Mutex<HashMap<i32, Sender<i32>>>) {
    loop {
        match rustix::process::wait(WaitOptions::empty()) {
            Ok(Some((pid, status))) => {
                let code = exit_code(status);
                // Taking the lock here waits out any in-progress spawn.
                let tx = waiters
                    .lock()
                    .expect("reaper lock")
                    .remove(&pid.as_raw_nonzero().get());
                if let Some(tx) = tx {
                    let _ = tx.send(code);
                }
            }
            // ECHILD: no children right now.
            Ok(None) | Err(_) => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}

/// Shell-style exit code: the status, or 128 + signal number.
pub fn exit_code(status: WaitStatus) -> i32 {
    if let Some(code) = status.exit_status() {
        code
    } else if let Some(sig) = status.terminating_signal() {
        128 + sig
    } else {
        255
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model is `proofs/Ownlab/Guest.lean`.
    #[test]
    fn everyone_gets_their_own_exit_code() {
        let reaper = Reaper::start();
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let reaper = reaper.clone();
                std::thread::spawn(move || {
                    for n in 0..25 {
                        let want = t * 25 + n;
                        // Some leave a child behind, which nobody waits for.
                        let orphan = if n % 5 == 0 { "true & " } else { "" };
                        let mut cmd = Command::new("sh");
                        cmd.arg("-c").arg(format!("{orphan}exit {want}"));
                        let spawned = reaper.spawn(&mut cmd).unwrap();
                        let patience = std::time::Duration::from_secs(20);
                        assert_eq!(spawned.exited.recv_timeout(patience), Ok(want));
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(reaper.waiters.lock().unwrap().is_empty());

        // Nothing starts that couldn't be entered before it is looked up.
        let file = std::env::temp_dir().join(format!("ownlab-reaper-{}", std::process::id()));
        let waiters = reaper.waiters.lock().unwrap();
        let thread = std::thread::spawn({
            let (reaper, file) = (reaper.clone(), file.clone());
            move || reaper.spawn(Command::new("touch").arg(file)).unwrap()
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        let early = file.exists();
        drop(waiters);
        let code = thread.join().unwrap().exited.recv();
        std::fs::remove_file(&file).unwrap();
        assert!(!early && code == Ok(0));
    }
}
