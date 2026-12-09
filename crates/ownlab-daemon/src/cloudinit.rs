//! cloud-init user-data for VMs.
//!
//! The user's own user-data is passed through unchanged. What ownlab sets
//! up itself ([`Ownlab`]: SSH keys, volume mounts, environment) is a small
//! cloud-config; with user-data too, both are combined into a MIME
//! multipart document, which cloud-init processes part by part: the user's
//! data first, then ownlab's, which *appends* to (rather than replaces) any
//! lists the user set.

use std::fmt::Write as _;

/// Prefixes cloud-init uses to detect a user-data type, and the MIME type
/// each one has inside a multipart document.
const TYPES: &[(&str, &str)] = &[
    ("#cloud-config-archive", "text/cloud-config-archive"),
    ("#cloud-config", "text/cloud-config"),
    ("#cloud-boothook", "text/cloud-boothook"),
    ("#include", "text/x-include-url"),
    ("#part-handler", "text/part-handler"),
    ("## template: jinja", "text/jinja2"),
    ("#!", "text/x-shellscript"),
];

/// The MIME type cloud-init would assign to `data`.
fn content_type(data: &str) -> &'static str {
    TYPES
        .iter()
        .find(|(prefix, _)| data.starts_with(prefix))
        .map_or("text/plain", |(_, t)| t)
}

/// What ownlab sets up in a VM through cloud-init.
#[derive(Debug, Default)]
pub struct Ownlab<'a> {
    pub ssh_keys: &'a [String],
    /// Volumes: disk serial, mount path, read-only.
    pub mounts: Vec<(String, String, bool)>,
    /// Variables for `/etc/environment`.
    pub env: Vec<(String, String)>,
}

impl Ownlab<'_> {
    fn is_empty(&self) -> bool {
        self.ssh_keys.is_empty() && self.mounts.is_empty() && self.env.is_empty()
    }
}

/// Rewrites ownlab's block of `/etc/environment` (its lines are the
/// arguments) on every boot, before logins, keeping everything else.
const ENV_SCRIPT: &str = "f=/etc/environment; touch $f; \
sed -i '/^# ownlab-begin$/,/^# ownlab-end$/d' $f; \
{ echo '# ownlab-begin'; printf '%s\\n' \"$@\"; echo '# ownlab-end'; } >> $f";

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
    if !o.env.is_empty() {
        s.push_str("bootcmd:\n");
        let _ = write!(s, "  - [sh, -c, {}, sh", quoted(ENV_SCRIPT));
        for (k, v) in &o.env {
            // pam_env takes `KEY=value`, or `KEY="value"` to keep spaces.
            let line = if v.chars().any(char::is_whitespace) {
                format!("{k}=\"{v}\"")
            } else {
                format!("{k}={v}")
            };
            let _ = write!(s, ", {}", quoted(&line));
        }
        s.push_str("]\n");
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

    // A boundary that doesn't occur in the user's data.
    let mut boundary = String::from("==ownlab-user-data==");
    while user.contains(&boundary) {
        boundary.push('=');
    }
    let mut out =
        format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\nMIME-Version: 1.0\n\n");

    if user.starts_with("Content-Type:") {
        // Already MIME: nest it as a part with its own headers.
        let _ = write!(out, "--{boundary}\n{user}");
    } else {
        let _ = write!(
            out,
            "--{boundary}\nContent-Type: {}; charset=\"utf-8\"\nMIME-Version: 1.0\nContent-Disposition: attachment; filename=\"user-data\"\n\n{user}",
            content_type(user)
        );
    }
    if !out.ends_with('\n') {
        out.push('\n');
    }
    let _ = write!(
        out,
        "--{boundary}\nContent-Type: text/cloud-config; charset=\"utf-8\"\nMIME-Version: 1.0\nContent-Disposition: attachment; filename=\"ownlab.cfg\"\n\n{}--{boundary}--\n",
        ownlab_config(ownlab, true)
    );
    out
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
    fn mounts_and_env() {
        let o = Ownlab {
            mounts: vec![
                ("ownlab-vol-0".into(), "/srv/data".into(), false),
                ("ownlab-vol-1".into(), "/srv/ro".into(), true),
            ],
            env: vec![("A".into(), "1".into()), ("B".into(), "two words".into())],
            ..Ownlab::default()
        };
        let ud = user_data(None, &o);
        assert!(ud.contains(
            "  - [\"/dev/disk/by-id/virtio-ownlab-vol-0\", \"/srv/data\", ext4, \"defaults,nofail\", \"0\", \"2\"]\n"
        ));
        assert!(ud.contains("\"/srv/ro\", ext4, \"ro,nofail\","));
        assert!(ud.contains("bootcmd:\n  - [sh, -c, \""));
        assert!(ud.ends_with(", sh, \"A=1\", \"B=\\\"two words\\\"\"]\n"));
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

    #[test]
    fn combined_is_multipart_with_detected_type() {
        let keys = ["ssh-ed25519 AAAA".to_owned()];
        let ud = user_data(Some("#!/bin/sh\necho hi"), &keys_only(&keys));
        assert!(ud.starts_with("Content-Type: multipart/mixed; boundary=\"==ownlab-user-data==\""));
        assert!(ud.contains("Content-Type: text/x-shellscript;"));
        assert!(ud.contains("echo hi\n--==ownlab-user-data==\n"));
        assert!(ud.contains("merge_how:"));
        assert!(ud.contains("  - \"ssh-ed25519 AAAA\""));
        assert!(ud.ends_with("--==ownlab-user-data==--\n"));
    }

    #[test]
    fn boundary_avoids_collisions() {
        let keys = ["k".to_owned()];
        let ud = user_data(
            Some("#cloud-config\n# ==ownlab-user-data==\n"),
            &keys_only(&keys),
        );
        assert!(ud.contains("boundary=\"==ownlab-user-data===\""));
        assert!(ud.contains("Content-Type: text/cloud-config;"));
    }

    #[test]
    fn detection_prefers_longest_prefix() {
        assert_eq!(
            content_type("#cloud-config-archive\n- a"),
            "text/cloud-config-archive"
        );
        assert_eq!(content_type("#cloud-config\n"), "text/cloud-config");
        assert_eq!(content_type("hello"), "text/plain");
    }
}
