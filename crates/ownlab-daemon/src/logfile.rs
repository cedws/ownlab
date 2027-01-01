//! Instance output logs with a size cap.
//!
//! A workload that prints without pause would otherwise fill the disk: its
//! `console.log` is rotated to `console.log.1` (replacing the previous one)
//! once it reaches [`MAX_LOG`], and so is the guest's `serial.log`, so an
//! instance keeps at most twice that of each.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::task::JoinHandle;

/// Size at which a log is rotated.
pub const MAX_LOG: u64 = 64 * 1024 * 1024;

/// An append-only log file, rotated at `max` bytes.
pub struct CappedLog {
    path: PathBuf,
    file: Option<tokio::fs::File>,
    size: u64,
    max: u64,
}

impl CappedLog {
    pub fn new(path: PathBuf, max: u64) -> Self {
        Self {
            path,
            file: None,
            size: 0,
            max,
        }
    }

    pub async fn write(&mut self, mut data: &[u8]) -> std::io::Result<()> {
        while !data.is_empty() {
            if self.file.is_none() {
                let file = tokio::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(&self.path)
                    .await?;
                self.size = file.metadata().await?.len();
                self.file = Some(file);
            }
            if self.size >= self.max {
                self.file = None;
                tokio::fs::rename(&self.path, rotated(&self.path)).await?;
                continue;
            }
            let room = usize::try_from(self.max - self.size).unwrap_or(usize::MAX);
            let (now, rest) = data.split_at(data.len().min(room));
            if let Some(f) = &mut self.file {
                f.write_all(now).await?;
                // tokio writes in the background: make it land now.
                f.flush().await?;
            }
            self.size += now.len() as u64;
            data = rest;
        }
        Ok(())
    }
}

pub fn rotated(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".1");
    p.into()
}

/// The last 64 KiB of a log, across its rotation; empty if there is none.
pub async fn tail(path: &Path) -> String {
    String::from_utf8_lossy(&last(path, 64 * 1024).await).into_owned()
}

async fn last(path: &Path, bytes: u64) -> Vec<u8> {
    let mut out = Vec::new();
    for p in [path, &rotated(path)] {
        let room = bytes - out.len() as u64;
        let Ok(mut f) = tokio::fs::File::open(p).await else {
            continue;
        };
        let len = f.metadata().await.map_or(0, |m| m.len());
        let start = std::io::SeekFrom::Start(len.saturating_sub(room));
        let mut part = Vec::new();
        if f.seek(start).await.is_ok() && f.take(room).read_to_end(&mut part).await.is_ok() {
            out.splice(0..0, part);
        }
    }
    out
}

/// Reads a log while it is written, from the oldest output that is kept.
/// Nothing is left out as long as it is no more than one file behind.
pub struct Follower {
    path: PathBuf,
    /// The file it is in. It stays readable once it is replaced.
    file: Option<tokio::fs::File>,
}

impl Follower {
    pub fn new(path: PathBuf) -> Self {
        Self { path, file: None }
    }

    /// What comes next, or nothing if all that was written was read.
    pub async fn read(&mut self) -> Vec<u8> {
        loop {
            let chunk = self.chunk().await;
            if !chunk.is_empty() {
                return chunk;
            }
            let Some(next) = self.next().await else {
                return chunk;
            };
            // Nothing is written to a file that another has replaced, but
            // something may have been just before.
            let chunk = self.chunk().await;
            if !chunk.is_empty() {
                return chunk;
            }
            self.file = Some(next);
        }
    }

    async fn chunk(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(f) = &mut self.file {
            let _ = f.take(1 << 20).read_to_end(&mut out).await;
        }
        out
    }

    /// The file to go on with, if this one was replaced.
    async fn next(&self) -> Option<tokio::fs::File> {
        let ours = match &self.file {
            Some(f) => Some(id(f).await?),
            None => None,
        };
        // In this order: if the one before is ours, this is the one right
        // after it.
        let now = open(&self.path).await;
        let before = open(&rotated(&self.path)).await;
        let is_ours = |f: &Option<(_, _)>| ours.is_some() && f.as_ref().map(|(_, id)| *id) == ours;
        if is_ours(&now) {
            return None;
        }
        let next = if is_ours(&before) {
            now
        } else {
            before.or(now)
        };
        next.map(|(f, _)| f)
    }
}

/// What tells a file from all others that are open.
async fn id(f: &tokio::fs::File) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    f.metadata().await.ok().map(|m| (m.dev(), m.ino()))
}

async fn open(path: &Path) -> Option<(tokio::fs::File, (u64, u64))> {
    let f = tokio::fs::File::open(path).await.ok()?;
    let id = id(&f).await?;
    Some((f, id))
}

/// A FIFO the VMM writes an instance's output to, copied into a
/// [`CappedLog`] (the VMM writes plain files without a limit).
pub struct FifoLog {
    /// Held until the VMM has opened the FIFO, so the copy doesn't see
    /// end-of-file before the VMM starts writing.
    writer: Option<tokio::net::unix::pipe::Sender>,
    copy: JoinHandle<()>,
}

impl FifoLog {
    /// Create the FIFO at `fifo` and start copying it into `log`.
    pub fn start(fifo: &Path, log: PathBuf) -> Result<Self> {
        let _ = std::fs::remove_file(fifo);
        rustix::fs::mknodat(
            rustix::fs::CWD,
            fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .with_context(|| format!("creating {}", fifo.display()))?;
        let mut reader = tokio::net::unix::pipe::OpenOptions::new()
            .open_receiver(fifo)
            .with_context(|| format!("opening {}", fifo.display()))?;
        let writer = tokio::net::unix::pipe::OpenOptions::new()
            .open_sender(fifo)
            .with_context(|| format!("opening {}", fifo.display()))?;
        let copy = tokio::spawn(async move {
            let mut log = CappedLog::new(log, MAX_LOG);
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match reader.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Err(e) = log.write(&buf[..n]).await {
                            tracing::warn!("writing {}: {e}", log.path.display());
                        }
                    }
                }
            }
        });
        Ok(Self {
            writer: Some(writer),
            copy,
        })
    }

    /// The VMM has opened the FIFO (or failed to start): the copy ends
    /// when the VMM exits.
    pub fn vmm_started(&mut self) {
        self.writer = None;
    }

    /// Wait for the copy to take in everything the VMM wrote, which has
    /// exited (or never started).
    pub async fn finish(&mut self) {
        self.writer = None;
        if self.copy.is_finished() {
            return;
        }
        if tokio::time::timeout(std::time::Duration::from_secs(5), &mut self.copy)
            .await
            .is_err()
        {
            self.copy.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rotates_at_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        let mut log = CappedLog::new(path.clone(), 10);
        log.write(b"0123456").await.unwrap();
        log.write(b"789abcdef").await.unwrap();
        log.write(b"ghijklmnopq").await.unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("console.log.1")).unwrap(),
            "abcdefghij"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "klmnopq");
        assert_eq!(tail(&path).await, "abcdefghijklmnopq");
        assert_eq!(tail(&dir.path().join("none")).await, "");
    }

    /// The model is `proofs/Ownlab/Logs.lean`.
    #[tokio::test]
    async fn logs_are_kept_as_the_model_says() {
        let bytes = |s: &str| {
            if s == "-" {
                Vec::new()
            } else {
                s.as_bytes().to_vec()
            }
        };
        for line in include_str!("../testdata/logs.txt").lines().skip(2) {
            let l: Vec<&str> = line.split(' ').collect();
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("console.log");
            let mut log = CappedLog::new(path.clone(), l[0].parse().unwrap());
            for data in l[2].split(',') {
                if data == "restart" {
                    log = CappedLog::new(path.clone(), l[0].parse().unwrap());
                } else {
                    log.write(&bytes(data)).await.unwrap();
                }
            }
            let read = |p: &Path| std::fs::read(p).unwrap_or_default();
            assert_eq!(read(&path), bytes(l[3]), "{line}");
            assert_eq!(read(&rotated(&path)), bytes(l[4]), "{line}");
            let end = last(&path, l[1].parse().unwrap()).await;
            assert_eq!(end, bytes(l[5]), "{line}");
        }
    }

    /// The model is `proofs/Ownlab/Follow.lean`.
    #[tokio::test]
    async fn logs_are_followed_as_the_model_says() {
        for line in include_str!("../testdata/follow.txt").lines().skip(2) {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("console.log");
            let (max, steps) = line.split_once(' ').unwrap();
            let mut log = CappedLog::new(path.clone(), max.parse().unwrap());
            let mut follower = Follower::new(path);
            for step in steps.split(',') {
                match step.split_once(':').unwrap() {
                    ("write", data) => log.write(data.as_bytes()).await.unwrap(),
                    (_, data) => {
                        let read = follower.read().await;
                        assert_eq!(String::from_utf8(read).unwrap(), data, "{line}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn fifo_copies_until_the_writer_closes() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("console.fifo");
        let log = dir.path().join("console.log");
        let mut f = FifoLog::start(&fifo, log.clone()).unwrap();
        // Like the VMM: open the FIFO for writing, write, exit.
        let mut vmm = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
        f.vmm_started();
        std::io::Write::write_all(&mut vmm, b"hello\n").unwrap();
        drop(vmm);
        f.finish().await;
        f.finish().await;
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "hello\n");
    }
}
