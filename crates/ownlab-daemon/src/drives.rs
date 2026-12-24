//! Drives added to a machine that runs ownlab OS, for volumes to be stored on.
//!
//! The daemon has no privileges to format, unlock, or mount them: `osd`, the
//! OS's own daemon, does, and is asked over its control socket. It doesn't
//! trust the daemon either: a drive that isn't blank is only erased once
//! someone at the machine agrees.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use axum::Json;
use axum::extract::Path as UrlPath;
use axum::http::StatusCode;
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full};
use hyper::Method;
use hyper::http::Request;
use ownlab_api::api::{DriveSetup, DrivesView};
use ownlab_api::name::Name;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use crate::api::routes::{Api, admin, read};
use crate::api::{ConflictError, R};

/// `osd`'s control socket, and where it mounts drives.
const SOCKET: &str = "/run/os.sock";
const MOUNTS: &str = "/data/drives";

/// Whether the host has drives to manage: it runs ownlab OS.
pub fn available() -> bool {
    Path::new(SOCKET).exists()
}

/// Where a drive's volumes are. It fails if the drive isn't mounted, so that
/// nothing is ever looked for, or made, in its place.
pub fn volumes_dir(drive: &Name) -> Result<PathBuf> {
    volumes_in(Path::new(MOUNTS), drive)
}

fn volumes_in(mounts: &Path, drive: &Name) -> Result<PathBuf> {
    let dir = mounts.join(drive.as_str());
    let device = |p: &Path| rustix::fs::stat(p).map(|s| s.st_dev);
    let mounted = match (device(&dir), device(mounts)) {
        (Ok(own), Ok(parent)) => own != parent,
        _ => false,
    };
    if !mounted {
        bail!("drive `{drive}` isn't connected");
    }
    Ok(dir.join("volumes"))
}

/// Whether the OS still knows the drive: it has a mountpoint until it is
/// forgotten.
pub fn is_known(drive: &Name) -> bool {
    Path::new(MOUNTS).join(drive.as_str()).exists()
}

pub fn routes() -> Api {
    Api::default()
        .route(
            Method::GET,
            "/v1/drives",
            read("list_drives", "The host's drives besides its own"),
            list,
        )
        .route(
            Method::POST,
            "/v1/drives/{id}/setup",
            admin(
                "set_up_drive",
                "Set up a drive for volumes; it goes on at the machine itself",
            )
            .status(StatusCode::ACCEPTED),
            set_up,
        )
        .route(
            Method::POST,
            "/v1/drives/cancel",
            admin("cancel_drive", "Stop setting up a drive"),
            cancel,
        )
        .route(
            Method::DELETE,
            "/v1/drives/{name}",
            admin("forget_drive", "Forget a drive that is gone for good"),
            forget,
        )
}

async fn list() -> R<Json<DrivesView>> {
    let body = ask(&Method::GET, "/drives").await?;
    let drives = serde_json::from_slice(&body).context("reading the OS's list of drives")?;
    Ok(Json(drives))
}

async fn set_up(UrlPath(id): UrlPath<String>, Json(req): Json<DriveSetup>) -> R<StatusCode> {
    ask(
        &Method::POST,
        &format!("/drives/{}/setup?name={}", encode(&id), req.name),
    )
    .await?;
    Ok(StatusCode::ACCEPTED)
}

async fn cancel() -> R<StatusCode> {
    ask(&Method::POST, "/drives/cancel").await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn forget(UrlPath(name): UrlPath<String>) -> R<StatusCode> {
    ask(&Method::DELETE, &format!("/drives/{}", encode(&name))).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn encode(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

async fn ask(method: &Method, path: &str) -> Result<Bytes> {
    if !available() {
        bail!(ConflictError(NOT_OS.into()));
    }
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header(hyper::header::HOST, "os")
        .body(Full::new(Bytes::new()))?;
    let res = ownlab_client::unix::send(Path::new(SOCKET), req)
        .await
        .context("asking the OS")?;
    let ok = res.status().is_success();
    let body = res.into_body().collect().await?.to_bytes();
    if !ok {
        let message = String::from_utf8_lossy(&body).trim().to_owned();
        bail!(ConflictError(message));
    }
    Ok(body)
}

const NOT_OS: &str = "only ownlab OS manages drives";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_drive_that_is_not_mounted_has_no_volumes() {
        let tmp = tempfile::tempdir().unwrap();
        let drive: Name = "tank".parse().unwrap();
        assert!(volumes_in(tmp.path(), &drive).is_err());
        // Only its mountpoint is there.
        std::fs::create_dir(tmp.path().join("tank")).unwrap();
        assert!(volumes_in(tmp.path(), &drive).is_err());
    }

    #[test]
    fn a_mounted_drive_does() {
        // /proc is another filesystem than /.
        let drive: Name = "proc".parse().unwrap();
        assert_eq!(
            volumes_in(Path::new("/"), &drive).unwrap(),
            Path::new("/proc/volumes")
        );
    }
}
