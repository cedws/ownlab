//! Scheduling primitives.
//!
//! The daemon's scheduler loop uses these to decide when jobs run:
//!
//! - [`next_after`]: the next cron occurrence in the job's time zone.
//!   Missed ticks while the daemon was down are not replayed.
//! - [`backoff`]: delay before restarting a failed instance.
//!
//! Concurrency policies (`allow`, `forbid`, `replace`), timeouts, and run
//! history are applied by the daemon, which owns instance state.

use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Local, TimeZone, Utc};
use croner::Cron;

/// Check a cron expression and optional IANA time zone: both must be
/// known, and the schedule must have a next occurrence (`0 0 30 2 *`, the
/// 30th of February, never does).
pub fn validate(expr: &str, timezone: Option<&str>) -> Result<()> {
    next_after(expr, timezone, Utc::now().timestamp()).map(drop)
}

/// The first occurrence strictly after `after` (Unix seconds), as Unix
/// seconds. Without a time zone the host's local zone is used.
pub fn next_after(expr: &str, timezone: Option<&str>, after: i64) -> Result<i64> {
    let cron = Cron::from_str(expr).with_context(|| format!("invalid schedule `{expr}`"))?;
    let after_utc: DateTime<Utc> = Utc
        .timestamp_opt(after, 0)
        .single()
        .context("timestamp out of range")?;
    let next = match timezone {
        Some(tz) => {
            let tz = chrono_tz::Tz::from_str(tz)
                .map_err(|_| anyhow::anyhow!("unknown time zone `{tz}`"))?;
            cron.find_next_occurrence(&after_utc.with_timezone(&tz), false)
                .map(|t| t.timestamp())
        }
        None => cron
            .find_next_occurrence(&after_utc.with_timezone(&Local), false)
            .map(|t| t.timestamp()),
    };
    next.with_context(|| format!("schedule `{expr}` never runs"))
}

/// Exponential restart backoff: 1s, 2s, 4s, ... capped at 60s.
pub fn backoff(restarts: u32) -> Duration {
    Duration::from_secs(1u64 << restarts.min(6)).min(Duration::from_secs(60))
}

/// Proofs about the code itself, by Kani (see `proofs/README.md`).
#[cfg(kani)]
mod verified {
    use super::*;

    /// Of every number of restarts, the wait is between 1 and 60 seconds,
    /// and never shorter than after one restart less.
    #[kani::proof]
    fn backoff_grows_and_is_capped() {
        let n: u32 = kani::any();
        let wait = backoff(n).as_secs();
        assert!((1..=60).contains(&wait));
        assert!(n == 0 || backoff(n - 1).as_secs() <= wait);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_occurrence_in_zone() {
        // 2026-01-01T00:00:00Z; 03:00 in Amsterdam (UTC+1) is 02:00Z.
        let start = 1_767_225_600;
        let next = next_after("0 3 * * *", Some("Europe/Amsterdam"), start).unwrap();
        assert_eq!(next - start, 2 * 3600);
    }

    #[test]
    fn seconds_field_and_nicknames() {
        validate("*/10 * * * * *", None).unwrap();
        validate("@hourly", Some("UTC")).unwrap();
        assert!(validate("61 * * * *", None).is_err());
        assert!(validate("@daily", Some("Mars/Base")).is_err());
        // The 30th of February.
        let never = validate("0 0 30 2 *", None).unwrap_err();
        assert!(never.to_string().contains("never runs"), "{never}");
        validate("0 0 29 2 *", None).unwrap();
        let next = next_after("*/10 * * * * *", Some("UTC"), 1_767_225_600).unwrap();
        assert_eq!(next, 1_767_225_610);
    }

    #[test]
    fn backoff_caps() {
        assert_eq!(backoff(0), Duration::from_secs(1));
        assert_eq!(backoff(3), Duration::from_secs(8));
        assert_eq!(backoff(30), Duration::from_secs(60));
    }

    /// Against the model in `proofs/Ownlab/Small.lean`.
    #[test]
    fn backoff_matches_the_model() {
        for line in include_str!("../testdata/backoff.txt").lines().skip(2) {
            let (restarts, secs) = line.split_once(" = ").unwrap();
            let got = backoff(restarts.parse().unwrap());
            assert_eq!(got, Duration::from_secs(secs.parse().unwrap()), "{line}");
        }
    }
}
