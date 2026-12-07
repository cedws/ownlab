//! Instance metadata service and workload identity.
//!
//! Served by the daemon at `169.254.169.254:80` inside its namespace. The
//! caller is identified by its source address, which the firewall's
//! anti-spoofing rules guarantee. An instance can only see its own data.
//!
//! Requests need a session token from `PUT /v1/session` (header
//! `X-Ownlab-Session-TTL`), and requests carrying `X-Forwarded-For` are
//! rejected. This blocks SSRF through simple GET-only proxies, as with AWS
//! `IMDSv2`.
//!
//! | Endpoint | Returns |
//! |---|---|
//! | `GET /v1/instance` | identity, networks, image |
//! | `GET /v1/user-data` | the workload's user data (404 if none) |
//! | `GET /v1/secrets/<name>` | a secret granted to the workload |
//! | `GET /v1/buckets/<name>/credentials` | temporary S3 credentials |
//! | `GET /v1/identity/token?audience=<aud>` | ES256 JWT |
//! | `GET /.well-known/openid-configuration`, `/.well-known/jwks.json` | OIDC discovery (no session needed) |

mod server;
mod signer;

pub use server::{Backend, Identity, NetworkInfo, router};
pub use signer::{Signer, random_bytes, random_hex, write_private};
