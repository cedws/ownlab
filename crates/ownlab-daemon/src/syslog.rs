//! What ownlab itself has to say: its own log, kept in a file so that the web
//! console can show it, also from before the daemon was last started.
//!
//! The supervisor and the inner daemon write the same file, one JSON object
//! per line, each with a single write that appends. Only the inner daemon
//! replaces a file that is full.

use std::collections::VecDeque;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use ownlab_api::status::{LogLevel, LogRecord};
use time::OffsetDateTime;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

use crate::api::{D, R};
use crate::logfile::Follower;

/// Size at which the file is replaced; the one before is kept.
const MAX: u64 = 8 << 20;

/// Records sent first, unless the client says how many.
const TAIL: usize = 500;

/// Where to write, once that is known.
static LOG: OnceLock<Log> = OnceLock::new();

struct Log {
    path: PathBuf,
    /// Whether this process replaces the file when it is full.
    rotates: bool,
    lock: std::sync::Mutex<()>,
}

/// From now on, keep what this process logs.
pub fn start(path: PathBuf, rotates: bool) {
    let _ = LOG.set(Log {
        path,
        rotates,
        lock: std::sync::Mutex::default(),
    });
}

/// Keep one record. Nobody can be told if that fails: this is the log.
fn write(record: &LogRecord) {
    if let Some(log) = LOG.get() {
        let _ = log.write(record, MAX);
    }
}

/// Log an error that is printed elsewhere.
pub fn error(message: String) {
    write(&LogRecord {
        time: OffsetDateTime::now_utc(),
        level: LogLevel::Error,
        target: env!("CARGO_CRATE_NAME").into(),
        message,
        fields: std::collections::BTreeMap::new(),
    });
}

impl Log {
    fn write(&self, record: &LogRecord, max: u64) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(record)?;
        line.push(b'\n');
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let open = || {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&self.path)
        };
        // Opened every time: the other process may have replaced it.
        let mut file = open()?;
        if self.rotates && file.metadata()?.len() >= max {
            std::fs::rename(&self.path, crate::logfile::rotated(&self.path))?;
            file = open()?;
        }
        file.write_all(&line)
    }
}

/// Keeps what is logged with `tracing`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemLog;

impl<S: Subscriber> Layer<S> for SystemLog {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if LOG.get().is_none() {
            return;
        }
        let mut record = LogRecord {
            time: OffsetDateTime::now_utc(),
            level: level(*event.metadata().level()),
            target: event.metadata().target().to_owned(),
            message: String::new(),
            fields: std::collections::BTreeMap::new(),
        };
        event.record(&mut Fields(&mut record));
        write(&record);
    }
}

fn level(l: Level) -> LogLevel {
    match l {
        Level::ERROR => LogLevel::Error,
        Level::WARN => LogLevel::Warn,
        Level::INFO => LogLevel::Info,
        Level::DEBUG => LogLevel::Debug,
        Level::TRACE => LogLevel::Trace,
    }
}

struct Fields<'a>(&'a mut LogRecord);

impl Visit for Fields<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => value.clone_into(&mut self.0.message),
            // Of libraries that log with the `log` crate.
            "log.target" => value.clone_into(&mut self.0.target),
            name if name.starts_with("log.") => {}
            name => {
                self.0.fields.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        self.record_str(field, &format!("{value:?}"));
    }
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct LogParams {
    #[serde(default)]
    follow: bool,
    /// How many past records to send first (500 by default).
    tail: Option<usize>,
}

/// The log as newline-delimited JSON, oldest first.
pub async fn show(State(d): D, Query(q): Query<LogParams>) -> R<Response> {
    let mut lines = Lines::new(&d.cfg.system_log());
    let past = lines.last(q.tail.unwrap_or(TAIL)).await;
    let past = futures_util::stream::iter([Ok::<_, std::io::Error>(past)]);
    let body = if q.follow {
        let live = futures_util::stream::unfold(lines, async |mut lines| {
            loop {
                let more = lines.read().await;
                if !more.is_empty() {
                    return Some((Ok(Bytes::from(more)), lines));
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        });
        Body::from_stream(futures_util::StreamExt::chain(past, live))
    } else {
        Body::from_stream(past)
    };
    Ok(([(header::CONTENT_TYPE, "application/x-ndjson")], body).into_response())
}

/// Reads whole lines.
struct Lines {
    log: Follower,
    /// The beginning of a line whose end wasn't there yet.
    rest: Vec<u8>,
}

impl Lines {
    fn new(path: &Path) -> Self {
        Self {
            log: Follower::new(path.to_owned()),
            rest: Vec::new(),
        }
    }

    /// The lines that were added; nothing if there are none.
    async fn read(&mut self) -> Vec<u8> {
        loop {
            let chunk = self.log.read().await;
            if chunk.is_empty() {
                return chunk;
            }
            self.rest.extend(chunk);
            if let Some(end) = self.rest.iter().rposition(|b| *b == b'\n') {
                let rest = self.rest.split_off(end + 1);
                return std::mem::replace(&mut self.rest, rest);
            }
        }
    }

    /// The last `n` lines of what there is.
    async fn last(&mut self, n: usize) -> Bytes {
        let mut last = VecDeque::new();
        loop {
            let lines = self.read().await;
            if lines.is_empty() {
                return last.into_iter().flatten().collect();
            }
            for line in lines.split_inclusive(|b| *b == b'\n') {
                last.push_back(line.to_vec());
                if last.len() > n {
                    last.pop_front();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::layer::SubscriberExt as _;

    use super::*;

    fn log(dir: &Path, rotates: bool) -> Log {
        Log {
            path: dir.join("system.log"),
            rotates,
            lock: std::sync::Mutex::default(),
        }
    }

    fn record(message: &str) -> LogRecord {
        LogRecord {
            time: OffsetDateTime::UNIX_EPOCH,
            level: LogLevel::Info,
            target: "test".into(),
            message: message.into(),
            fields: std::collections::BTreeMap::new(),
        }
    }

    fn messages(lines: &[u8]) -> Vec<String> {
        lines
            .split(|b| *b == b'\n')
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_slice::<LogRecord>(l).unwrap().message)
            .collect()
    }

    #[tokio::test]
    async fn the_log_is_followed_across_files() {
        let dir = tempfile::tempdir().unwrap();
        let (inner, outer) = (log(dir.path(), true), log(dir.path(), false));
        for i in 0..3 {
            inner.write(&record(&format!("{i}")), 1 << 20).unwrap();
        }
        let mut lines = Lines::new(&inner.path);
        assert_eq!(messages(&lines.last(2).await), ["1", "2"]);
        assert_eq!(lines.read().await, b"");
        // The supervisor never replaces the file.
        outer.write(&record("3"), 1).unwrap();
        assert!(!dir.path().join("system.log.1").exists());
        assert_eq!(messages(&lines.read().await), ["3"]);
        // The daemon does, and the supervisor goes on with the new one.
        inner.write(&record("4\nin one line"), 1).unwrap();
        outer.write(&record("5"), 1).unwrap();
        assert_eq!(messages(&lines.read().await), ["4\nin one line", "5"]);
        let mut all = Lines::new(&inner.path);
        assert_eq!(messages(&all.last(9).await).len(), 6);
    }

    #[test]
    fn events_become_records() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("system.log");
        start(path.clone(), true);
        let subscriber = tracing_subscriber::registry().with(SystemLog);
        tracing::subscriber::with_default(subscriber, || {
            tracing::warn!(port = 80, name = %"web", "it is {}", "busy");
        });
        let text = std::fs::read_to_string(path).unwrap();
        let found = text
            .lines()
            .map(|l| serde_json::from_str::<LogRecord>(l).unwrap())
            .find(|r| r.message == "it is busy")
            .unwrap();
        assert_eq!(found.level, LogLevel::Warn);
        assert!(found.target.ends_with("syslog::tests"), "{}", found.target);
        assert_eq!(found.fields["port"], "80");
        assert_eq!(found.fields["name"], "web");
    }
}
