//! cloud-init user-data for VMs.
//!
//! The user's own user-data is passed through unchanged. When the workload
//! also has `ssh_keys`, both are combined into a MIME multipart document,
//! which cloud-init processes part by part: the user's data first, then a
//! small cloud-config with the keys that *appends* to (rather than
//! replaces) any `ssh_authorized_keys` the user set.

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

fn ssh_keys_config(keys: &[String], merge: bool) -> String {
    let mut s = String::from("#cloud-config\n");
    if merge {
        s.push_str("merge_how:\n  - name: list\n    settings: [append]\n  - name: dict\n    settings: [no_replace, recurse_list]\n");
    }
    if !keys.is_empty() {
        s.push_str("ssh_authorized_keys:\n");
        for k in keys {
            // JSON strings are valid YAML scalars and escape everything.
            let quoted = serde_json::to_string(k.trim()).unwrap_or_default();
            let _ = writeln!(s, "  - {quoted}");
        }
    }
    s
}

/// The user-data document to put on the `NoCloud` seed.
pub fn user_data(user: Option<&str>, ssh_keys: &[String]) -> String {
    let Some(user) = user else {
        return ssh_keys_config(ssh_keys, false);
    };
    if ssh_keys.is_empty() {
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
        "--{boundary}\nContent-Type: text/cloud-config; charset=\"utf-8\"\nMIME-Version: 1.0\nContent-Disposition: attachment; filename=\"ownlab-ssh-keys.cfg\"\n\n{}--{boundary}--\n",
        ssh_keys_config(ssh_keys, true)
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_only_is_plain_cloud_config() {
        let ud = user_data(None, &["ssh-ed25519 AAAA me@host".into()]);
        assert_eq!(
            ud,
            "#cloud-config\nssh_authorized_keys:\n  - \"ssh-ed25519 AAAA me@host\"\n"
        );
        assert_eq!(user_data(None, &[]), "#cloud-config\n");
    }

    #[test]
    fn user_data_alone_passes_through() {
        let script = "#!/bin/sh\necho hi\n";
        assert_eq!(user_data(Some(script), &[]), script);
    }

    #[test]
    fn combined_is_multipart_with_detected_type() {
        let ud = user_data(Some("#!/bin/sh\necho hi"), &["ssh-ed25519 AAAA".into()]);
        assert!(ud.starts_with("Content-Type: multipart/mixed; boundary=\"==ownlab-user-data==\""));
        assert!(ud.contains("Content-Type: text/x-shellscript;"));
        assert!(ud.contains("echo hi\n--==ownlab-user-data==\n"));
        assert!(ud.contains("merge_how:"));
        assert!(ud.contains("  - \"ssh-ed25519 AAAA\""));
        assert!(ud.ends_with("--==ownlab-user-data==--\n"));
    }

    #[test]
    fn boundary_avoids_collisions() {
        let ud = user_data(
            Some("#cloud-config\n# ==ownlab-user-data==\n"),
            &["k".into()],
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
