//! The daemon's own settings: `config.toml`, edited in place (comments and
//! layout stay), and the restart that applies them.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result, bail};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use ownlab_api::api::ConfigView;
use serde_json::Value;

use super::{ApiError, D, R};
use crate::daemon::Daemon;
use crate::paths::Settings;

pub(super) async fn show(State(d): D) -> R<Json<ConfigView>> {
    let (settings, error) = match read(&d).and_then(|text| Settings::parse(&text)) {
        Ok(s) => (s, None),
        Err(e) => (d.cfg.settings.clone(), Some(format!("{e:#}"))),
    };
    Ok(Json(ConfigView {
        file: d.cfg.config_file.display().to_string(),
        restart_needed: error.is_none() && settings != d.cfg.settings,
        settings: serde_json::to_value(settings).map_err(anyhow::Error::from)?,
        error,
    }))
}

/// Set (or, with `null`, remove) settings by name, e.g.
/// `{"registry.enabled": true, "s3_port": null}`. Nothing is written unless
/// a daemon could start with the result.
pub(super) async fn change(
    State(d): D,
    Json(changes): Json<BTreeMap<String, Value>>,
) -> R<Json<ConfigView>> {
    {
        let _guard = d.write_lock.lock().await;
        let text = edit(&read(&d)?, &changes).map_err(bad)?;
        Settings::parse(&text)
            .and_then(|s| d.cfg.with_settings(s))
            .map_err(bad)?;
        write(&d.cfg.config_file, &text)?;
    }
    tracing::info!(
        settings = changes.keys().cloned().collect::<Vec<_>>().join(", "),
        "config.toml changed through the API"
    );
    show(State(d)).await
}

/// Stop every instance and start the daemon again with the settings in
/// `config.toml`. Answers before it does.
pub(super) async fn restart(State(d): D) -> R<StatusCode> {
    // It may have been edited by hand: refuse now rather than fail to start.
    Settings::parse(&read(&d)?)
        .and_then(|s| d.cfg.with_settings(s))
        .map_err(bad)?;
    tokio::spawn(async move {
        // Let the answer out: it may go through tailscaled, which stops
        // with the daemon.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        d.restart.notify_one();
    });
    Ok(StatusCode::ACCEPTED)
}

#[allow(clippy::needless_pass_by_value)] // for `map_err`
fn bad(e: anyhow::Error) -> ApiError {
    ApiError(StatusCode::UNPROCESSABLE_ENTITY, format!("{e:#}"))
}

/// The file's text; empty if there is none.
fn read(d: &Daemon) -> Result<String> {
    let path = &d.cfg.config_file;
    match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        r => r.with_context(|| format!("reading {}", path.display())),
    }
}

fn edit(text: &str, changes: &BTreeMap<String, Value>) -> Result<String> {
    let mut doc: toml_edit::DocumentMut = text.parse()?;
    for (key, value) in changes {
        let (table, name) = match key.split_once('.') {
            // Programs the daemon runs on the host: whoever may use the
            // API may not choose those.
            Some(("tools", _)) => bail!("`{key}` can only be set in the file itself"),
            Some((table, name)) => (
                doc.entry(table)
                    .or_insert_with(toml_edit::table)
                    .as_table_like_mut()
                    .with_context(|| format!("`{table}` is not a table"))?,
                name,
            ),
            None if key == "tools" => bail!("`tools` can only be set in the file itself"),
            None => (doc.as_table_mut() as &mut dyn toml_edit::TableLike, &**key),
        };
        if value.is_null() {
            table.remove(name);
            continue;
        }
        let mut new = toml_value(value).with_context(|| format!("`{key}`"))?;
        match table.get_mut(name).and_then(toml_edit::Item::as_value_mut) {
            Some(old) => {
                // Keeps a comment after the value.
                *new.decor_mut() = old.decor().clone();
                *old = new;
            }
            None => {
                table.insert(name, toml_edit::Item::Value(new));
            }
        }
    }
    Ok(doc.to_string())
}

fn toml_value(v: &Value) -> Result<toml_edit::Value> {
    Ok(match v {
        Value::Bool(b) => (*b).into(),
        Value::String(s) => s.as_str().into(),
        Value::Number(n) => n.as_i64().context("not an integer")?.into(),
        Value::Array(a) => {
            toml_edit::Value::Array(a.iter().map(toml_value).collect::<Result<_>>()?)
        }
        _ => bail!("expected a string, a number, true, false, or a list"),
    })
}

/// Replace the file at once, so a crash can't leave half of it. A symlink
/// stays one: the file it points to is replaced.
fn write(path: &Path, text: &str) -> Result<()> {
    let result = || -> Result<()> {
        use std::io::Write as _;
        let path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let partial = path.with_extension("toml.new");
        let mut file = std::fs::File::create(&partial)?;
        if let Ok(meta) = std::fs::metadata(&path) {
            file.set_permissions(meta.permissions())?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&partial, &path)?;
        Ok(())
    };
    result().with_context(|| {
        format!(
            "writing {} (if something else manages it, such as Nix, change it there)",
            path.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn changes(v: Value) -> BTreeMap<String, Value> {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn edits_keep_the_rest_of_the_file() {
        let text = "# mine\ns3_port = 9000 # for backups\nbind = \"127.0.0.1\"\n\n[tailscale]\n# joined\nenabled = true\n";
        let out = edit(
            text,
            &changes(json!({
                "s3_port": 9443,
                "bind": null,
                "tailscale.tags": ["tag:ownlab"],
                "registry.enabled": true,
            })),
        )
        .unwrap();
        assert_eq!(
            out,
            "# mine\ns3_port = 9443 # for backups\n\n[tailscale]\n# joined\nenabled = true\ntags = [\"tag:ownlab\"]\n\n[registry]\nenabled = true\n"
        );
        let s = Settings::parse(&out).unwrap();
        assert!(s.registry.enabled && s.tailscale.enabled);
        assert_eq!(s.s3_port, Some(9443));
    }

    #[test]
    fn edits_that_cannot_be_made() {
        for (key, value) in [
            ("tools.mkfs_ext4", json!("/tmp/evil")),
            ("tools", json!("x")),
            ("s3_port", json!({"a": 1})),
            ("s3_port", json!(1.5)),
        ] {
            assert!(edit("", &changes(json!({ key: value }))).is_err(), "{key}");
        }
        // Unknown names and wrong types are left to the parser.
        for (key, value) in [("nope", json!(1)), ("registry.enabled", json!("yes"))] {
            let out = edit("", &changes(json!({ key: value }))).unwrap();
            assert!(Settings::parse(&out).is_err(), "{key}");
        }
    }

    #[test]
    fn writes_through_symlinks_and_keeps_permissions() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (real, link) = (dir.path().join("real.toml"), dir.path().join("config.toml"));
        std::fs::write(&real, "").unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        write(&link, "s3_port = 1\n").unwrap();
        assert!(link.is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "s3_port = 1\n");
        let mode = std::fs::metadata(&real).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// The model is `proofs/Ownlab/Client.lean`.
    #[test]
    fn settings_change_as_the_model_says() {
        let entries = |s: &str| -> BTreeMap<String, Value> {
            (s.split(',').filter(|e| *e != "none"))
                .map(|e| {
                    let (k, v) = e.split_once('=').unwrap();
                    (k.to_owned(), serde_json::from_str(v).unwrap())
                })
                .collect()
        };
        for line in include_str!("../../testdata/settings.txt").lines().skip(2) {
            let w: Vec<&str> = line.split(' ').collect();
            let mut file: Vec<String> = entries(w[0])
                .iter()
                .map(|(k, v)| format!("{k} = {v}\n"))
                .collect();
            file.sort_by_key(|l| l.contains('.'));
            let Ok(text) = edit(&file.concat(), &entries(w[1])) else {
                assert_eq!(w[2], "refused", "{line}");
                continue;
            };
            let mut now = BTreeMap::new();
            for (k, v) in toml::from_str::<BTreeMap<String, Value>>(&text).unwrap() {
                match v {
                    Value::Object(table) => {
                        now.extend(table.into_iter().map(|(n, v)| (format!("{k}.{n}"), v)));
                    }
                    v => drop(now.insert(k, v)),
                }
            }
            assert_eq!(now, entries(w[2]), "{line}");
        }
    }
}
