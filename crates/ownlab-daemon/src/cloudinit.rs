//! cloud-init user-data for VMs.
//!
//! The user's own user-data is passed through unchanged. What ownlab sets
//! up itself ([`Ownlab`]: SSH keys, volume mounts) is a small
//! cloud-config; with user-data too, both are combined into a MIME
//! multipart document, which cloud-init processes part by part: the user's
//! data first, then ownlab's, which *appends* to (rather than replaces) any
//! lists the user set.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

/// What ownlab sets up in a VM through cloud-init.
#[derive(Debug, Default)]
pub struct Ownlab<'a> {
    pub ssh_keys: &'a [String],
    /// Volumes: disk serial, mount path, read-only.
    pub mounts: Vec<(String, String, bool)>,
}

impl Ownlab<'_> {
    /// A digest of what ownlab sets up through cloud-init, which a VM's
    /// instance-id follows (see `instance::instance_id`).
    pub fn digest(&self) -> String {
        use sha2::Digest;
        hex::encode(&sha2::Sha256::digest(ownlab_config(self, false))[..8])
    }

    fn is_empty(&self) -> bool {
        self.ssh_keys.is_empty() && self.mounts.is_empty()
    }
}

/// A JSON string, which is also a YAML scalar that escapes everything.
fn quoted(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_default()
}

fn ownlab_config(o: &Ownlab, merge: bool) -> String {
    let mut s = String::from("#cloud-config\n");
    if merge {
        s.push_str("merge_how:\n  - name: list\n    settings: [append]\n  - name: dict\n    settings: [no_replace, recurse_list]\n");
    }
    if !o.ssh_keys.is_empty() {
        s.push_str("ssh_authorized_keys:\n");
        for k in o.ssh_keys {
            let _ = writeln!(s, "  - {}", quoted(k.trim()));
        }
    }
    if !o.mounts.is_empty() {
        // `nofail`: a volume that fails to mount doesn't stop the boot.
        s.push_str("mounts:\n");
        for (serial, path, read_only) in &o.mounts {
            let opts = if *read_only {
                "ro,nofail"
            } else {
                "defaults,nofail"
            };
            let _ = writeln!(
                s,
                "  - [{}, {}, ext4, {}, \"0\", \"2\"]",
                quoted(&format!("/dev/disk/by-id/virtio-{serial}")),
                quoted(path),
                quoted(opts),
            );
        }
    }
    s
}

/// The user-data document to put on the `NoCloud` seed.
pub fn user_data(user: Option<&str>, ownlab: &Ownlab) -> String {
    let Some(user) = user else {
        return ownlab_config(ownlab, false);
    };
    if ownlab.is_empty() {
        return user.to_owned();
    }

    combine(user, &ownlab_config(ownlab, true))
}

/// Whether cloud-init reads `user` as a MIME document: it looks for this in
/// the first 4 KiB, but a script may have it, too.
fn is_mime(user: &str) -> bool {
    let start = user.as_bytes()[..user.len().min(4096)].to_ascii_lowercase();
    start.windows(13).any(|w| w == b"mime-version:") && !user.trim_start().starts_with('#')
}

/// The user's data and ownlab's as one MIME document.
///
/// The model is `proofs/Ownlab/CloudInit.lean`.
fn combine(user: &str, ownlab: &str) -> String {
    // A boundary that doesn't occur in the user's data.
    let mut boundary = String::from("==ownlab-user-data==");
    while user.contains(&boundary) {
        boundary.push('=');
    }
    // cloud-init finds out itself what is in a part of `text/plain`. In
    // base64, as it garbles what isn't ASCII otherwise.
    let part = |name: &str, data: &str| {
        format!(
            "Content-Type: text/plain; charset=\"utf-8\"\nMIME-Version: 1.0\nContent-Transfer-Encoding: base64\nContent-Disposition: attachment; filename=\"{name}\"\n\n{}",
            STANDARD.encode(data)
        )
    };
    let user = if is_mime(user) {
        // Nested as a part with its own headers.
        user.to_owned()
    } else {
        part("user-data", user)
    };
    let ownlab = part("ownlab.cfg", ownlab);
    format!(
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\nMIME-Version: 1.0\n\n--{boundary}\n{user}\n--{boundary}\n{ownlab}\n--{boundary}--\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys_only(keys: &[String]) -> Ownlab<'_> {
        Ownlab {
            ssh_keys: keys,
            ..Ownlab::default()
        }
    }

    #[test]
    fn mounts() {
        let o = Ownlab {
            mounts: vec![
                ("ownlab-vol-0".into(), "/srv/data".into(), false),
                ("ownlab-vol-1".into(), "/srv/ro".into(), true),
            ],
            ..Ownlab::default()
        };
        let ud = user_data(None, &o);
        assert!(ud.contains(
            "  - [\"/dev/disk/by-id/virtio-ownlab-vol-0\", \"/srv/data\", ext4, \"defaults,nofail\", \"0\", \"2\"]\n"
        ));
        assert!(ud.contains("\"/srv/ro\", ext4, \"ro,nofail\","));
    }

    #[test]
    fn keys_only_is_plain_cloud_config() {
        let keys = ["ssh-ed25519 AAAA me@host".to_owned()];
        let ud = user_data(None, &keys_only(&keys));
        assert_eq!(
            ud,
            "#cloud-config\nssh_authorized_keys:\n  - \"ssh-ed25519 AAAA me@host\"\n"
        );
        assert_eq!(user_data(None, &Ownlab::default()), "#cloud-config\n");
    }

    #[test]
    fn user_data_alone_passes_through() {
        let script = "#!/bin/sh\necho hi\n";
        assert_eq!(user_data(Some(script), &Ownlab::default()), script);
    }

    /// What is in the parts of a combined document.
    fn parts(ud: &str) -> Vec<String> {
        let boundary = ud.split('"').nth(1).unwrap();
        let delimiter = format!("\n--{boundary}");
        let parts = ud.split(&delimiter).skip(1);
        parts
            .filter(|p| *p != "--\n")
            .map(|p| match p.split_once("base64\n") {
                Some((_, rest)) => {
                    let data = rest.split_once("\n\n").unwrap().1;
                    String::from_utf8(STANDARD.decode(data).unwrap()).unwrap()
                }
                None => p[1..].to_owned(),
            })
            .collect()
    }

    #[test]
    fn combined_is_multipart() {
        let keys = ["ssh-ed25519 AAAA".to_owned()];
        for user in [
            "#!/bin/sh\necho hi",
            "#cloud-config\na: \u{e9}\u{1f980}\n",
            "",
        ] {
            let ud = user_data(Some(user), &keys_only(&keys));
            assert!(
                ud.starts_with(
                    "Content-Type: multipart/mixed; boundary=\"==ownlab-user-data==\"\n"
                )
            );
            assert!(ud.is_ascii());
            let parts = parts(&ud);
            assert_eq!(parts[0], user);
            assert!(parts[1].starts_with("#cloud-config\nmerge_how:"));
            assert!(parts[1].ends_with("  - \"ssh-ed25519 AAAA\"\n"));
            assert_eq!(parts.len(), 2);
        }
    }

    #[test]
    fn mime_is_nested() {
        let keys = ["k".to_owned()];
        for user in [
            "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"B\"\n\n--B--\n",
            "content-type: multipart/mixed; boundary=\"==ownlab-user-data==\"\nmime-version: 1.0\n\n",
        ] {
            let ud = user_data(Some(user), &keys_only(&keys));
            assert_eq!(parts(&ud)[0], user);
        }
        assert!(!is_mime("#!/bin/sh\necho 'MIME-Version: 1.0'\n"));
        assert!(
            !is_mime("Content-Type: text/plain\n"),
            "nor is it to cloud-init"
        );
    }

    #[test]
    fn combines_as_the_model_says() {
        for line in include_str!("../testdata/cloudinit.txt").lines().skip(2) {
            let l: Vec<String> = line
                .split(' ')
                .map(|h| {
                    String::from_utf8(hex::decode(h.trim_start_matches('x')).unwrap()).unwrap()
                })
                .collect();
            assert_eq!(combine(&l[0], &l[1]), l[2], "{line}");
        }
    }
}
