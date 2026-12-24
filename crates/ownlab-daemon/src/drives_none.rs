//! Without the `os` feature there are no drives: volumes are on the host's own
//! disk.

use std::path::PathBuf;

use anyhow::{Result, bail};
use ownlab_api::name::Name;

pub fn available() -> bool {
    false
}

pub fn volumes_dir(_: &Name) -> Result<PathBuf> {
    bail!("only ownlab OS stores volumes on other drives")
}

pub fn is_known(_: &Name) -> bool {
    false
}
