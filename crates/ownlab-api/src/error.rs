//! Error types.

/// Errors produced while parsing or validating API types.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    // Not `#[from]`: that would also make it the error's `source()`, and
    // `{:#}` formatting would print the parse error twice.
    #[error("failed to parse manifest: {0}")]
    Toml(toml::de::Error),

    #[error(
        "failed to parse manifest: {0}\nNetworks, the `networks`, `allow`, `egress`, \
         `buckets`, and `tailnet` fields, and databases' `host_port` are replaced by the \
         project's `policy`, e.g.\n\
         policy = \"\"\"\napi -> db:5432\napi -> internet: api.stripe.com:443\n\
         api -> bucket:uploads (read-write)\n\"\"\"\n\
         Who on the tailnet may connect is up to the tailnet's own policy."
    )]
    Legacy(toml::de::Error),

    #[error("invalid configuration:\n{}", format_all(.0))]
    Invalid(Vec<ValidationError>),
}

impl From<toml::de::Error> for Error {
    fn from(e: toml::de::Error) -> Self {
        Self::Toml(e)
    }
}

/// A single semantic problem in a manifest or resource spec.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {message}")]
pub struct ValidationError {
    /// Where the problem is, e.g. `workload[api].allow[0].to`.
    pub path: String,
    pub message: String,
}

impl ValidationError {
    pub fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
        }
    }
}

fn format_all(errors: &[ValidationError]) -> String {
    errors
        .iter()
        .map(|e| format!("  - {e}"))
        .collect::<Vec<_>>()
        .join("\n")
}
