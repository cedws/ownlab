//! ES256 signing of workload identity tokens.

use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Holds the P-256 signing key (persisted as hex under the data dir).
#[derive(Clone)]
pub struct Signer {
    key: SigningKey,
    kid: String,
    issuer: String,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer")
            .field("kid", &self.kid)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Load the key at `path`, creating it on first use.
    pub fn load_or_create(path: &Path, issuer: &str) -> Result<Self> {
        let key = if let Ok(hex_key) = std::fs::read_to_string(path) {
            let bytes = hex::decode(hex_key.trim()).context("decoding signing key")?;
            SigningKey::from_slice(&bytes).context("invalid signing key")?
        } else {
            let key = generate()?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            write_private(path, &hex::encode(key.to_bytes()))?;
            key
        };
        let kid = hex::encode(&Sha256::digest(key.verifying_key().to_sec1_bytes())[..8]);
        Ok(Self {
            key,
            kid,
            issuer: issuer.trim_end_matches('/').to_owned(),
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Sign `claims` as a compact JWS.
    pub fn sign(&self, claims: &Value) -> Result<String> {
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid });
        let input = format!(
            "{}.{}",
            B64.encode(serde_json::to_vec(&header)?),
            B64.encode(serde_json::to_vec(claims)?)
        );
        let sig: Signature = self.key.sign(input.as_bytes());
        Ok(format!("{input}.{}", B64.encode(sig.to_bytes())))
    }

    /// Verify a token's signature and expiry, returning its claims.
    pub fn verify(&self, token: &str, now: i64) -> Result<Value> {
        let mut parts = token.split('.');
        let (Some(h), Some(c), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            bail!("malformed token");
        };
        let sig = Signature::from_slice(&B64.decode(s)?).context("bad signature encoding")?;
        let vk: &VerifyingKey = self.key.verifying_key();
        vk.verify(format!("{h}.{c}").as_bytes(), &sig)
            .context("bad signature")?;
        let claims: Value = serde_json::from_slice(&B64.decode(c)?)?;
        if claims["exp"].as_i64().is_some_and(|exp| exp < now) {
            bail!("token expired");
        }
        Ok(claims)
    }

    /// The public key set (JWKS).
    pub fn jwks(&self) -> Value {
        let point = self.key.verifying_key().to_sec1_point(false);
        let x = point.x().map(|x| B64.encode(x)).unwrap_or_default();
        let y = point.y().map(|y| B64.encode(y)).unwrap_or_default();
        json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256",
            "kid": self.kid, "x": x, "y": y,
        }]})
    }

    /// OIDC discovery document.
    pub fn openid_configuration(&self) -> Value {
        json!({
            "issuer": self.issuer,
            "jwks_uri": format!("{}/.well-known/jwks.json", self.issuer),
            "response_types_supported": ["id_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "claims_supported": ["sub", "aud", "exp", "iat", "iss", "nbf", "jti", "ownlab"],
        })
    }
}

/// A fresh P-256 key from the OS RNG.
fn generate() -> Result<SigningKey> {
    loop {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).context("reading the OS random number generator")?;
        // Rejection sampling: almost every 32-byte string is a valid scalar.
        if let Ok(key) = SigningKey::from_slice(&bytes) {
            return Ok(key);
        }
    }
}

/// Write `path` readable only by the owner: whole, or not at all. What is
/// kept there can't be made again, and an empty file would be taken for it.
pub fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let partial = path.with_extension("partial");
    let write = || -> std::io::Result<()> {
        // One that was left may have other permissions.
        match std::fs::remove_file(&partial) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&partial)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&partial, path)
    };
    write().with_context(|| format!("writing {}", path.display()))
}

/// `n` random bytes from the OS RNG.
pub fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut bytes = vec![0u8; n];
    getrandom::fill(&mut bytes).context("reading the OS random number generator")?;
    Ok(bytes)
}

/// `n` random bytes as lowercase hex.
pub fn random_hex(n: usize) -> Result<String> {
    random_bytes(n).map(hex::encode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        let s = Signer::load_or_create(&path, "http://issuer/").unwrap();
        assert_eq!(s.issuer(), "http://issuer");
        let token = s
            .sign(&json!({"sub": "p/w/i", "exp": 2_000_000_000}))
            .unwrap();
        assert_eq!(s.verify(&token, 1_000).unwrap()["sub"], "p/w/i");
        assert!(s.verify(&token, 2_000_000_001).is_err());

        // Only the owner can read it, also if an earlier try was cut short.
        let mode = |p: &Path| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode(&path), 0o600);
        let other = dir.path().join("other");
        std::fs::write(other.with_extension("partial"), "half").unwrap();
        write_private(&other, "whole").unwrap();
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "whole");
        assert_eq!(mode(&other), 0o600);
        assert!(!other.with_extension("partial").exists());

        // Reloading yields the same key.
        let again = Signer::load_or_create(&path, "http://issuer").unwrap();
        assert_eq!(again.verify(&token, 1_000).unwrap()["sub"], "p/w/i");
        assert_eq!(again.jwks(), s.jwks());

        // Tampering breaks the signature.
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = B64.encode(br#"{"sub":"evil","exp":2000000000}"#);
        parts[1] = &forged;
        assert!(s.verify(&parts.join("."), 1_000).is_err());

        let jwk = &s.jwks()["keys"][0];
        assert_eq!(B64.decode(jwk["x"].as_str().unwrap()).unwrap().len(), 32);
    }
}
