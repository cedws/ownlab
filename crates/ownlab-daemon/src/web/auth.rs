//! Passkey sign-in for the web console.
//!
//! There is one user: whoever holds a registered passkey. The first passkey
//! is registered by whoever opens the console first (over the tailnet, so
//! the tailnet policy decides who can); after that, registering another
//! takes a signed-in session, and `ownlab web reset` (on the host) removes
//! them all. The relying party is the node's tailnet name.
//!
//! Sessions are random tokens in a `__Host-` cookie (`Secure`, `HttpOnly`,
//! `SameSite=Strict`), kept in memory: restarting the daemon signs
//! everyone out.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use webauthn_rp::bin::{Decode, Encode};
use webauthn_rp::request::auth::AuthenticationVerificationOptions;
use webauthn_rp::request::register::{
    CredProtect, PublicKeyCredentialUserEntity, RegistrationVerificationOptions,
    USER_HANDLE_MAX_LEN, UserHandle64,
};
use webauthn_rp::request::{
    AsciiDomain, DomainOrigin, ExtensionInfo, FixedCapHashSet, InsertResult,
    PublicKeyCredentialDescriptor, RpId,
};
use webauthn_rp::response::CredentialId;
use webauthn_rp::response::register::{CompressedPubKey, DynamicState, StaticState};
use webauthn_rp::{
    AuthenticatedCredential, DiscoverableAuthentication64, DiscoverableAuthenticationServerState,
    DiscoverableCredentialRequestOptions, PublicKeyCredentialCreationOptions, Registration,
    RegistrationServerState,
};

use super::oauth::OAuth;
use crate::store::{PasskeyRecord, Store};

pub const COOKIE: &str = "__Host-ownlab-session";
const SESSION_TTL: Duration = Duration::from_hours(12);
/// Ceremonies in flight.
const CEREMONIES: usize = 1024;
/// Ceremonies each peer may start in the time they last, so that nobody can
/// use up everyone's.
const CEREMONIES_PER_PEER: usize = 32;
const CEREMONY_TTL: Duration = Duration::from_mins(5);
const MAX_SESSIONS: usize = 1024;

type PubKey = CompressedPubKey<[u8; 32], [u8; 32], [u8; 48], Vec<u8>>;

/// Where the console is served: the relying party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// The node's tailnet name, e.g. `ownlab.tail1234.ts.net`.
    pub host: String,
    pub port: u16,
}

impl Site {
    /// `https://host[:port]`.
    pub fn origin(&self) -> String {
        if self.port == 443 {
            format!("https://{}", self.host)
        } else {
            format!("https://{}:{}", self.host, self.port)
        }
    }

    /// The `Host` header requests for it carry.
    pub fn authority(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    fn rp_id(&self) -> Result<RpId> {
        Ok(RpId::Domain(
            AsciiDomain::try_from(self.host.clone())
                .map_err(|e| anyhow!("{} is not a valid relying party: {e:?}", self.host))?,
        ))
    }
}

pub struct Auth {
    store: Store,
    registrations: Mutex<FixedCapHashSet<RegistrationServerState<USER_HANDLE_MAX_LEN>>>,
    logins: Mutex<FixedCapHashSet<DiscoverableAuthenticationServerState>>,
    /// When each peer started its recent ceremonies.
    started: Mutex<HashMap<String, Vec<Instant>>>,
    /// Access for other clients, which passkeys approve.
    pub oauth: OAuth,
    /// By the SHA-256 of their tokens.
    sessions: Mutex<Sessions>,
}

struct Session {
    /// The passkey it was opened with; removing that ends it.
    passkey: String,
    expires: Instant,
}

type Sessions = HashMap<[u8; 32], Session>;

fn valid<'a>(sessions: &'a Sessions, token: &str) -> Option<&'a Session> {
    let session = sessions.get(&hash(token));
    session.filter(|s| s.expires > Instant::now())
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auth").finish_non_exhaustive()
    }
}

pub(super) fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

impl Auth {
    pub fn new(store: Store) -> Self {
        Self {
            oauth: OAuth::new(store.clone()),
            store,
            registrations: Mutex::new(FixedCapHashSet::new(CEREMONIES)),
            logins: Mutex::new(FixedCapHashSet::new(CEREMONIES)),
            started: Mutex::default(),
            sessions: Mutex::default(),
        }
    }

    /// Whether any passkey is registered.
    pub fn has_passkeys(&self) -> Result<bool> {
        Ok(!self.store.passkeys()?.is_empty())
    }

    pub fn passkeys(&self) -> Result<Vec<PasskeyRecord>> {
        self.store.passkeys()
    }

    /// Remove a passkey and end its sessions, and the access it gave to
    /// other clients; refuses to remove the last one
    /// (that would lock the console until the next visitor registers
    /// theirs).
    pub fn remove_passkey(&self, id: &str) -> Result<bool> {
        let mut sessions = lock(&self.sessions);
        let removed = self.store.remove_passkey(id)?;
        sessions.retain(|_, s| s.passkey != id);
        self.oauth.end_approved_by(Some(id))?;
        Ok(removed)
    }

    /// Remove every passkey, and end every session and other client's
    /// access (`ownlab web reset`).
    pub fn reset(&self) -> Result<usize> {
        let mut sessions = lock(&self.sessions);
        let n = self.store.remove_passkeys()?;
        sessions.clear();
        self.oauth.end_approved_by(None)?;
        Ok(n)
    }

    /// Count a ceremony `peer` starts; refuses if it has started too many.
    fn count_ceremony(&self, peer: &str) -> Result<()> {
        let mut started = lock(&self.started);
        started.retain(|_, times| {
            times.retain(|t| t.elapsed() < CEREMONY_TTL);
            !times.is_empty()
        });
        let mine = started.entry(peer.to_owned()).or_default();
        if mine.len() >= CEREMONIES_PER_PEER {
            bail!("too many sign-ins in progress; try again in a few minutes");
        }
        mine.push(Instant::now());
        Ok(())
    }

    fn user(&self) -> Result<UserHandle64> {
        let hex_id = self
            .store
            .web_user(|| hex::encode(UserHandle64::new().encode().unwrap_or([0; 64])))?;
        let bytes: [u8; USER_HANDLE_MAX_LEN] = hex::decode(&hex_id)
            .ok()
            .and_then(|b| b.try_into().ok())
            .context("the stored web console user handle is damaged")?;
        Ok(UserHandle64::decode(bytes).unwrap_or_else(|e| match e {}))
    }

    /// Start registering a passkey: the options for
    /// `navigator.credentials.create`.
    pub fn register_options(&self, site: &Site, peer: &str) -> Result<serde_json::Value> {
        self.count_ceremony(peer)?;
        let rp_id = site.rp_id()?;
        let user = self.user()?;
        let exclude = self
            .store
            .passkeys()?
            .into_iter()
            .filter_map(|k| {
                let id = CredentialId::<Vec<u8>>::decode(hex::decode(&k.id).ok()?).ok()?;
                Some(PublicKeyCredentialDescriptor {
                    id,
                    transports: webauthn_rp::response::AuthTransports::decode(0).ok()?,
                })
            })
            .collect();
        let entity = PublicKeyCredentialUserEntity {
            name: "ownlab"
                .try_into()
                .map_err(|e| anyhow!("user name: {e:?}"))?,
            id: &user,
            display_name: Some(
                "ownlab"
                    .try_into()
                    .map_err(|e| anyhow!("display name: {e:?}"))?,
            ),
        };
        let mut options = PublicKeyCredentialCreationOptions::passkey(&rp_id, entity, exclude);
        // Ask for credential protection, but don't make browsers refuse
        // authenticators without it (some passkey providers): signing in
        // requires user verification anyway.
        options.extensions.cred_protect =
            CredProtect::UserVerificationRequired(ExtensionInfo::AllowDontEnforceValue);
        let (server, client) = options
            .start_ceremony()
            .map_err(|e| anyhow!("starting the registration: {e:?}"))?;
        let value = serde_json::to_value(&client)?;
        match lock(&self.registrations).insert_or_replace_all_expired(server) {
            InsertResult::Success => Ok(value),
            _ => bail!("too many passkey registrations in progress; try again in a few minutes"),
        }
    }

    /// Finish registering a passkey from the browser's response (its
    /// `toJSON()` form), in a session. Without one it is registered only if
    /// there are no others, and signs its holder in: returns the new
    /// session's token.
    pub fn register(
        &self,
        site: &Site,
        response: &[u8],
        label: &str,
        session: Option<&str>,
    ) -> Result<Option<String>> {
        let registration = Registration::from_json_relaxed(response)
            .map_err(|e| anyhow!("the passkey response is malformed: {e}"))?;
        let challenge = registration
            .challenge_relaxed()
            .map_err(|e| anyhow!("the passkey response is malformed: {e}"))?;
        let server = lock(&self.registrations)
            .take(&challenge)
            .context("this passkey registration expired; try again")?;
        let origin = site.origin();
        let origins = [DomainOrigin::try_from(origin.as_str())
            .map_err(|e| anyhow!("origin {origin}: {e:?}"))?];
        let options = RegistrationVerificationOptions::<_, &str> {
            allowed_origins: &origins,
            ..RegistrationVerificationOptions::default()
        };
        let cred = server
            .verify(&site.rp_id()?, &registration, &options)
            .map_err(|e| anyhow!("the passkey couldn't be verified: {e}"))?;
        let static_state = cred.static_state().encode().unwrap_or_else(|e| match e {});
        let dynamic_state = cred.dynamic_state().encode().unwrap_or_else(|e| match e {});
        let record = PasskeyRecord {
            id: hex::encode(cred.id().encode().unwrap_or_else(|e| match e {})),
            label: label.to_owned(),
            created_at: OffsetDateTime::now_utc(),
            last_used: None,
            static_state: hex::encode(static_state),
            dynamic_state: hex::encode(dynamic_state),
        };
        self.add_passkey(&record, session)
    }

    fn add_passkey(&self, record: &PasskeyRecord, session: Option<&str>) -> Result<Option<String>> {
        if let Some(token) = session {
            // It may have ended since the request came, with all the
            // passkeys: then this one mustn't be left behind.
            let sessions = lock(&self.sessions);
            valid(&sessions, token).context("sign in to add a passkey")?;
            self.store.put_passkey(record)?;
            return Ok(None);
        }
        self.new_session(&record.id, || {
            if !self.store.add_first_passkey(record)? {
                bail!("a passkey is already registered: sign in with it");
            }
            Ok(())
        })
        .map(Some)
    }

    /// Start signing in: the options for `navigator.credentials.get`.
    pub fn login_options(&self, site: &Site, peer: &str) -> Result<serde_json::Value> {
        self.count_ceremony(peer)?;
        let rp_id = site.rp_id()?;
        let (server, client) = DiscoverableCredentialRequestOptions::passkey(&rp_id)
            .start_ceremony()
            .map_err(|e| anyhow!("starting the sign-in: {e:?}"))?;
        let value = serde_json::to_value(&client)?;
        match lock(&self.logins).insert_or_replace_all_expired(server) {
            InsertResult::Success => Ok(value),
            _ => bail!("too many sign-ins in progress; try again in a few minutes"),
        }
    }

    /// Finish signing in from the browser's response; returns a new session
    /// token.
    pub fn login(&self, site: &Site, response: &[u8]) -> Result<String> {
        let auth = DiscoverableAuthentication64::from_json_relaxed(response)
            .map_err(|e| anyhow!("the passkey response is malformed: {e}"))?;
        let challenge = auth
            .challenge_relaxed()
            .map_err(|e| anyhow!("the passkey response is malformed: {e}"))?;
        let server = lock(&self.logins)
            .take(&challenge)
            .context("this sign-in expired; try again")?;
        let user = self.user()?;
        if *auth.response().user_handle() != user {
            bail!("this passkey isn't registered with this ownlab");
        }
        let id = hex::encode(auth.raw_id().encode().unwrap_or_else(|e| match e {}));
        let mut record = self
            .store
            .passkeys()?
            .into_iter()
            .find(|k| k.id == id)
            .context("this passkey isn't registered with this ownlab (it may have been removed)")?;
        let raw_id = hex::decode(&record.id)?;
        let static_state = StaticState::<PubKey>::decode(&hex::decode(&record.static_state)?)
            .map_err(|e| anyhow!("stored passkey: {e}"))?;
        let dynamic: [u8; 7] = hex::decode(&record.dynamic_state)?
            .try_into()
            .map_err(|_| anyhow!("stored passkey: bad dynamic state"))?;
        let dynamic_state =
            DynamicState::decode(dynamic).map_err(|e| anyhow!("stored passkey: {e}"))?;
        let mut cred = AuthenticatedCredential::new(
            CredentialId::<&[u8]>::decode(&raw_id).map_err(|e| anyhow!("stored passkey: {e}"))?,
            &user,
            static_state,
            dynamic_state,
        )
        .map_err(|e| anyhow!("stored passkey: {e}"))?;
        let origin = site.origin();
        let origins = [DomainOrigin::try_from(origin.as_str())
            .map_err(|e| anyhow!("origin {origin}: {e:?}"))?];
        let options = AuthenticationVerificationOptions::<_, &str> {
            allowed_origins: &origins,
            ..AuthenticationVerificationOptions::default()
        };
        server
            .verify(&site.rp_id()?, &auth, &mut cred, &options)
            .map_err(|e| anyhow!("the passkey couldn't be verified: {e}"))?;
        record.dynamic_state =
            hex::encode(cred.dynamic_state().encode().unwrap_or_else(|e| match e {}));
        record.last_used = Some(OffsetDateTime::now_utc());
        self.new_session(&record.id, || {
            if !self.store.update_passkey(&record)? {
                bail!("this passkey was removed");
            }
            Ok(())
        })
    }

    /// Open a session for a passkey once `save` has stored it, with no chance
    /// for the passkey to be removed in between. Returns its token.
    fn new_session(&self, passkey: &str, save: impl FnOnce() -> Result<()>) -> Result<String> {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("the OS random number generator works");
        let token = hex::encode(b);
        let now = Instant::now();
        let mut sessions = lock(&self.sessions);
        save()?;
        sessions.retain(|_, s| s.expires > now);
        if sessions.len() >= MAX_SESSIONS
            && let Some(oldest) = sessions
                .iter()
                .min_by_key(|(_, s)| s.expires)
                .map(|(k, _)| *k)
        {
            sessions.remove(&oldest);
        }
        let session = Session {
            passkey: passkey.to_owned(),
            expires: now + SESSION_TTL,
        };
        sessions.insert(hash(&token), session);
        Ok(token)
    }

    pub fn valid_session(&self, token: &str) -> bool {
        self.session_passkey(token).is_some()
    }

    /// The passkey a session was opened with, if it is a valid one.
    pub fn session_passkey(&self, token: &str) -> Option<String> {
        valid(&lock(&self.sessions), token).map(|s| s.passkey.clone())
    }

    pub fn end_session(&self, token: &str) {
        lock(&self.sessions).remove(&hash(token));
    }

    /// The `Set-Cookie` value for a session.
    pub fn cookie(token: &str) -> String {
        format!(
            "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={}",
            SESSION_TTL.as_secs()
        )
    }

    /// The `Set-Cookie` value that clears the session cookie.
    pub fn clear_cookie() -> String {
        format!("{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: &str) -> PasskeyRecord {
        PasskeyRecord {
            id: id.into(),
            label: "test".into(),
            created_at: OffsetDateTime::now_utc(),
            last_used: None,
            static_state: String::new(),
            dynamic_state: String::new(),
        }
    }

    /// For passkeys that the browser has shown it has.
    impl Auth {
        /// As if everything had happened this much earlier.
        pub(in crate::web) fn wait(&self, t: Duration) {
            for s in lock(&self.sessions).values_mut() {
                s.expires = s.expires.checked_sub(t).unwrap();
            }
        }

        pub(in crate::web) fn add(
            &self,
            id: &str,
            session: Option<&str>,
        ) -> Result<Option<String>> {
            self.add_passkey(&record(id), session)
        }

        pub(in crate::web) fn log_in(&self, id: &str) -> Option<String> {
            let save = || {
                let there = self.store.update_passkey(&record(id))?;
                there.then_some(()).context("this passkey was removed")
            };
            self.new_session(id, save).ok()
        }
    }

    fn auth() -> (Auth, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("db")).unwrap();
        (Auth::new(store), dir)
    }

    fn site() -> Site {
        Site {
            host: "ownlab.tail1.ts.net".into(),
            port: 443,
        }
    }

    #[test]
    fn ceremony_options() {
        let (a, _dir) = auth();
        // The `PublicKeyCredential*OptionsJSON` the frontend decodes.
        let reg = a.register_options(&site(), "peer").unwrap();
        assert_eq!(reg["rp"]["id"], "ownlab.tail1.ts.net");
        assert_eq!(reg["authenticatorSelection"]["residentKey"], "required");
        assert_eq!(
            reg["authenticatorSelection"]["userVerification"],
            "required"
        );
        assert_eq!(
            reg["extensions"]["enforceCredentialProtectionPolicy"],
            false
        );
        assert!(reg["challenge"].is_string() && reg["user"]["id"].is_string());
        let login = a.login_options(&site(), "peer").unwrap();
        assert_eq!(login["rpId"], "ownlab.tail1.ts.net");
        assert_eq!(login["userVerification"], "required");
        // The same user handle every time.
        let again = a.register_options(&site(), "peer").unwrap();
        assert_eq!(again["user"]["id"], reg["user"]["id"]);
    }

    #[test]
    fn sessions() {
        let (a, _dir) = auth();
        let open = |id: &str| {
            let record = record(id);
            a.new_session(id, || a.store.put_passkey(&record)).unwrap()
        };
        let t = open("k1");
        assert!(a.valid_session(&t));
        assert!(!a.valid_session("nope"));
        a.end_session(&t);
        assert!(!a.valid_session(&t));

        // The only passkey stays, and so do its sessions.
        let t1 = open("k1");
        assert!(a.remove_passkey("k1").is_err());
        assert_eq!(a.passkeys().unwrap().len(), 1);
        assert!(a.valid_session(&t1));
        // Removing one of two ends its sessions only.
        let t2 = open("k2");
        assert!(a.remove_passkey("k1").unwrap());
        assert!(!a.remove_passkey("k1").unwrap());
        assert!(!a.valid_session(&t1));
        assert!(a.valid_session(&t2));

        assert_eq!(a.reset().unwrap(), 1);
        assert!(!a.valid_session(&t2));
        // Nor does a session that ended add another.
        assert!(a.add("k3", Some(&t2)).is_err());
        assert!(!a.has_passkeys().unwrap());
        // No session for a passkey that is gone by then.
        assert!(a.new_session("k2", || bail!("gone")).is_err());
        assert!(lock(&a.sessions).is_empty());
    }

    #[test]
    fn one_peer_cannot_use_up_the_sign_ins() {
        let (a, _dir) = auth();
        for _ in 0..CEREMONIES_PER_PEER {
            a.login_options(&site(), "one").unwrap();
        }
        assert!(a.login_options(&site(), "one").is_err());
        a.login_options(&site(), "other").unwrap();
    }

    #[test]
    fn bad_responses_are_refused() {
        let (a, _dir) = auth();
        assert!(a.register(&site(), b"{}", "x", None).is_err());
        assert!(a.login(&site(), b"not json").is_err());
        assert!(!a.has_passkeys().unwrap());
    }
}
