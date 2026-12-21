//! Shared types for ownlab: resource specs, the declarative TOML manifest, and
//! the request/response types of the daemon's REST API.
//!
//! Every other crate depends on this one. It has no I/O and no async code, so
//! that the CLI, the daemon, and the guest init can all share it cheaply.

pub mod api;
pub mod auth;
pub mod error;
pub mod guest;
pub mod manifest;
pub mod name;
pub mod net;
pub mod policy;
pub mod resource;
pub mod size;
pub mod status;

pub use error::{Error, ValidationError};
pub use manifest::Manifest;
pub use name::Name;

/// An RFC 3339 time, as the schema of the fields written like this.
#[derive(Debug, schemars::JsonSchema)]
#[schemars(with = "String", extend("format" = "date-time"))]
#[allow(dead_code)] // only its schema is used
pub struct Timestamp(String);
