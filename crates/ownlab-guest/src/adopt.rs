//! Taking a new identity: what a guest does first when it is resumed from a
//! snapshot, where it still believes to be the instance the snapshot is of.

use std::fs;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;

use anyhow::{Context, Result};
use ownlab_api::guest::Identity;

use crate::{Guest, log};

pub fn adopt(guest: &Guest, new: Identity, time: u64, entropy: &str) -> Result<()> {
    let mut current = guest.identity.lock().expect("lock");
    // Whatever comes up with random numbers next should find new ones.
    reseed(entropy).context("reseeding the random number generator")?;
    set_clock(time).context("setting the clock")?;
    crate::net::readdress(&current.interfaces, &new.interfaces)?;
    rustix::system::sethostname(new.hostname.as_bytes()).context("sethostname")?;

    let mut renamed = vec![(current.hostname.clone(), new.hostname.clone())];
    renamed.extend(
        current
            .interfaces
            .iter()
            .zip(&new.interfaces)
            .map(|(o, n)| (o.address.to_string(), n.address.to_string())),
    );
    let nameservers: Vec<_> = current
        .nameservers
        .iter()
        .zip(&new.nameservers)
        .map(|(o, n)| (o.to_string(), n.to_string()))
        .collect();
    for (path, changes) in [
        ("/etc/hostname", &renamed),
        ("/etc/hosts", &renamed),
        ("/etc/resolv.conf", &nameservers),
    ] {
        // The workload may have done away with them.
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        let changed = replace_words(&text, changes);
        if changed != text {
            fs::write(path, changed).with_context(|| format!("writing {path}"))?;
        }
    }
    log!("resumed as {}", new.hostname);
    *current = new;
    Ok(())
}

/// Replace whole words, leaving everything between them as it is.
fn replace_words(text: &str, changes: &[(String, String)]) -> String {
    text.split_inclusive(char::is_whitespace)
        .map(|piece| {
            let word = piece.trim_end();
            match changes.iter().find(|(old, _)| old == word) {
                Some((_, new)) => format!("{new}{}", &piece[word.len()..]),
                None => piece.to_owned(),
            }
        })
        .collect()
}

fn reseed(entropy: &str) -> Result<()> {
    /// `RNDRESEEDCRNG` (`linux/random.h`): `_IO('R', 0x07)`.
    const RNDRESEEDCRNG: libc::Ioctl = 0x5207;
    let mut random = fs::OpenOptions::new().write(true).open("/dev/urandom")?;
    random.write_all(entropy.as_bytes())?;
    // SAFETY: `random` is open, and this ioctl takes no argument.
    if unsafe { libc::ioctl(random.as_raw_fd(), RNDRESEEDCRNG, 0) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

fn set_clock(nanos: u64) -> Result<()> {
    // SAFETY: timespec is plain old data; all-zero is a valid value.
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    time.tv_sec = libc::time_t::try_from(nanos / 1_000_000_000)?;
    time.tv_nsec = libc::c_long::try_from(nanos % 1_000_000_000)?;
    // SAFETY: `time` is a valid timespec that outlives the call.
    if unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &raw const time) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::replace_words;

    #[test]
    fn replaces_only_whole_words() {
        let hosts = "127.0.0.1\tlocalhost\n10.80.0.2\tapi-abcde\n10.80.0.20\tapi-abcde2 # mine\n";
        let changes = [
            ("api-abcde".to_owned(), "api-xyz".to_owned()),
            ("10.80.0.2".to_owned(), "10.80.0.7".to_owned()),
        ];
        assert_eq!(
            replace_words(hosts, &changes),
            "127.0.0.1\tlocalhost\n10.80.0.7\tapi-xyz\n10.80.0.20\tapi-abcde2 # mine\n"
        );
        assert_eq!(replace_words("api-abcde", &changes), "api-xyz");
        assert_eq!(replace_words("", &changes), "");
    }

    /// The model is `proofs/Ownlab/Client.lean`.
    #[test]
    fn replaces_words_as_the_model_says() {
        let text = |s: &str| s.replace('_', " ").replace(';', "\n");
        for line in include_str!("../testdata/words.txt").lines().skip(2) {
            let w: Vec<&str> = line.split(' ').collect();
            let changes: Vec<(String, String)> = (w[0].split(',').filter(|c| *c != "none"))
                .map(|c| c.split_once('>').unwrap())
                .map(|(old, new)| (old.to_owned(), new.to_owned()))
                .collect();
            assert_eq!(replace_words(&text(w[1]), &changes), text(w[2]), "{line}");
        }
    }
}
