//! Opt-in observation lifecycle. Does not select a provider or make requests.
use nrr_domain::user_principal::UserPrincipal;
use nrr_storage::ip_insight_consent::{SourceConsent, SourceConsentRepository};
use nrr_storage::ip_insight_observation::{Generation, IpInsightRepository, Observation};
use rusqlite::{Connection, TransactionBehavior};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
};

#[derive(Clone, Eq, PartialEq)]
pub struct ConnectionToken {
    principal: String,
    ip: IpAddr,
    id: Generation,
}

#[derive(Clone, Eq, PartialEq)]
pub struct LookupToken {
    connection: ConnectionToken,
    id: Generation,
    provider: String,
    consent: Generation,
}

struct Active {
    connection: ConnectionToken,
    lookup: Option<LookupToken>,
    db_generation: Option<Generation>,
}

struct SourceGrant {
    id: Generation,
    revision: Option<String>,
}

impl SourceGrant {
    fn is_current(
        &self,
        db: &Connection,
        principal: &UserPrincipal,
        provider: &str,
    ) -> Result<bool, String> {
        let consent = source_choice(db, principal, provider)?;
        Ok(consent.revision == self.revision && (consent.allowed || consent.revision.is_none()))
    }
}

const MAX_ACTIVE_CONNECTIONS: usize = 16;
const MAX_SOURCE_GRANTS: usize = 128;

/// A single instance must own transitions in source-observation order.
/// Callers must never hold the DB mutex when invoking this coordinator.
/// This prototype is not wired to a producer or consent UI.
pub struct IpInsightCoordinator {
    // Lock order: grants → state → db. Grants are process-local only and
    // cannot authorize network traffic without an authenticated service UI.
    grants: Mutex<HashMap<(String, String), SourceGrant>>,
    state: Mutex<HashMap<(String, bool), Active>>,
    db: Arc<Mutex<Connection>>,
}

fn key(principal: &UserPrincipal, ip: IpAddr) -> (String, bool) {
    (principal.as_stored().to_string(), ip.is_ipv4())
}

fn valid_provider(provider: &str) -> bool {
    !provider.is_empty()
        && provider.len() <= 64
        && provider.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
        })
}

fn fresh_id() -> Result<Generation, String> {
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| "randomness unavailable")?;
    if id == [0; 32] {
        return Err("randomness unavailable".into());
    }
    Ok(id)
}

fn source_choice(
    db: &Connection,
    principal: &UserPrincipal,
    provider: &str,
) -> Result<SourceConsent, String> {
    SourceConsentRepository::new(db)
        .load(principal, provider)
        .map_err(|_| "source consent unavailable".into())
}

impl IpInsightCoordinator {
    pub fn new(db: Arc<Mutex<Connection>>) -> Self {
        Self {
            grants: Mutex::new(HashMap::new()),
            state: Mutex::new(HashMap::new()),
            db,
        }
    }

    /// Record an explicit source choice for this process only. The caller must
    /// authenticate the personal principal and obtain informed user consent.
    /// A process grant without a stored revision is only for offline fixtures.
    /// The prototype has a single fixture-backed adapter; this allowlist is
    /// not permission to send traffic or evidence of an available HTTPS path.
    pub fn grant_source(&self, principal: &UserPrincipal, provider: &str) -> Result<(), String> {
        if principal.is_baseline()
            || principal.as_stored().is_empty()
            || provider != "ip2location.io"
        {
            return Err("invalid source grant".into());
        }
        let mut grants = self
            .grants
            .lock()
            .map_err(|_| "source grants unavailable")?;
        let key = (principal.as_stored().to_string(), provider.to_string());
        if !grants.contains_key(&key) && grants.len() >= MAX_SOURCE_GRANTS {
            return Err("source grants capacity reached".into());
        }
        let db = self
            .db
            .lock()
            .map_err(|_| "observation database unavailable")?;
        let consent = source_choice(&db, principal, provider)?;
        if consent.revision.is_some() && !consent.allowed {
            return Err("source not authorized".into());
        }
        grants.insert(
            key,
            SourceGrant {
                id: fresh_id()?,
                revision: consent.revision,
            },
        );
        Ok(())
    }

    /// Re-granting uses a new token; results from an older grant stay invalid.
    pub fn revoke_source(&self, principal: &UserPrincipal, provider: &str) -> Result<bool, String> {
        if principal.is_baseline() || principal.as_stored().is_empty() || !valid_provider(provider)
        {
            return Err("invalid source grant".into());
        }
        let mut grants = self
            .grants
            .lock()
            .map_err(|_| "source grants unavailable")?;
        Ok(grants
            .remove(&(principal.as_stored().to_string(), provider.to_string()))
            .is_some())
    }

    /// Begin a connection only if none is active. The upstream producer must
    /// order observations; a mutex cannot correct already stale input.
    pub fn connect(
        &self,
        principal: &UserPrincipal,
        ip: IpAddr,
    ) -> Result<Option<ConnectionToken>, String> {
        if principal.is_baseline() || principal.as_stored().is_empty() {
            return Err("personal principal required".into());
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| "observation state unavailable")?;
        let k = key(principal, ip);
        if state.contains_key(&k) {
            return Ok(None);
        }
        if state.len() >= MAX_ACTIVE_CONNECTIONS {
            return Err("observation capacity reached".into());
        }
        let connection = ConnectionToken {
            principal: principal.as_stored().to_string(),
            ip,
            id: fresh_id()?,
        };
        state.insert(
            k,
            Active {
                connection: connection.clone(),
                lookup: None,
                db_generation: None,
            },
        );
        Ok(Some(connection))
    }

    /// The caller must choose an allowed provider before starting network work.
    /// Invalid input does not revoke a previous request; revocation calls `cancel`.
    /// A valid replacement revokes the previous request even on DB failure.
    pub fn start_lookup(
        &self,
        principal: &UserPrincipal,
        connection: &ConnectionToken,
        provider: &str,
    ) -> Result<Option<LookupToken>, String> {
        if !valid_provider(provider) {
            return Err("invalid provider".into());
        }
        let grants = self
            .grants
            .lock()
            .map_err(|_| "source grants unavailable")?;
        let grant = grants
            .get(&(principal.as_stored().to_string(), provider.to_string()))
            .ok_or("source not authorized")?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "observation state unavailable")?;
        let Some(active) = state.get_mut(&key(principal, connection.ip)).filter(|a| {
            a.connection == *connection && connection.principal == principal.as_stored()
        }) else {
            return Ok(None);
        };
        // A failed replacement must not leave the old response authorized.
        active.lookup = None;
        let mut db = self
            .db
            .lock()
            .map_err(|_| "observation database unavailable")?;
        let transaction = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| "observation database unavailable")?;
        if !grant.is_current(&transaction, principal, provider)? {
            return Err("source not authorized".into());
        }
        let repo = IpInsightRepository::new(&transaction);
        let previous = repo
            .predecessor(principal, connection.ip)
            .map_err(|_| "observation database unavailable")?;
        if active
            .db_generation
            .is_some_and(|generation| previous != Some((generation, Some(connection.ip))))
        {
            return Err("observation state changed".into());
        }
        let token = LookupToken {
            connection: connection.clone(),
            id: fresh_id()?,
            provider: provider.to_owned(),
            consent: grant.id,
        };
        if !repo
            .begin_for_connection(principal, connection.ip, token.id, connection.id, previous)
            .map_err(|_| "observation database unavailable")?
        {
            return Err("observation state changed".into());
        }
        transaction
            .commit()
            .map_err(|_| "observation database unavailable")?;
        active.lookup = Some(token.clone());
        active.db_generation = Some(token.id);
        Ok(Some(token))
    }

    /// Revoke this request even when its database invalidation fails.
    pub fn cancel(&self, principal: &UserPrincipal, token: &LookupToken) -> Result<bool, String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "observation state unavailable")?;
        let k = key(principal, token.connection.ip);
        let Some(active) = state.get_mut(&k).filter(|a| {
            a.lookup.as_ref() == Some(token) && token.connection.principal == principal.as_stored()
        }) else {
            return Ok(false);
        };
        active.lookup = None;
        let changed = (|| {
            let replacement = fresh_id()?;
            let db = self
                .db
                .lock()
                .map_err(|_| "observation database unavailable")?;
            let changed = IpInsightRepository::new(&db)
                .begin_for_connection(
                    principal,
                    token.connection.ip,
                    replacement,
                    token.connection.id,
                    Some((token.id, Some(token.connection.ip))),
                )
                .map_err(|_| "observation database unavailable".to_string())?;
            Ok::<_, String>((changed, replacement))
        })();
        match changed {
            Ok((true, generation)) => {
                if let Some(active) = state.get_mut(&k) {
                    active.db_generation = Some(generation);
                }
                Ok(true)
            }
            Ok((false, _)) => {
                state.remove(&k);
                Err("observation state changed".into())
            }
            Err(error) => {
                state.remove(&k);
                Err(error)
            }
        }
    }

    /// Invalidate the connection independently of which lookup ran last.
    pub fn disconnect(
        &self,
        principal: &UserPrincipal,
        connection: &ConnectionToken,
    ) -> Result<bool, String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| "observation state unavailable")?;
        let k = key(principal, connection.ip);
        if connection.principal != principal.as_stored()
            || !state.get(&k).is_some_and(|a| a.connection == *connection)
        {
            return Ok(false);
        }
        let active = state.remove(&k).ok_or("observation state changed")?;
        if let Some(generation) = active.db_generation {
            let db = self
                .db
                .lock()
                .map_err(|_| "observation database unavailable")?;
            if !IpInsightRepository::new(&db)
                .invalidate(principal, connection.ip, generation)
                .map_err(|_| "observation database unavailable")?
            {
                return Err("observation state changed".into());
            }
        }
        Ok(true)
    }

    /// Store an already obtained observation. This performs no network I/O,
    /// selects no source, and does not attest data freshness or its network path.
    /// `IpInsight` has publicly mutable fields: matching its claimed provider
    /// and address does not prove its origin. Only a trusted service-owned
    /// transport may supply it; it must never be accepted from UI or IPC input.
    pub fn commit_insight(
        &self,
        principal: &UserPrincipal,
        token: &LookupToken,
        result: &ip_insight_rs::IpInsight,
    ) -> Result<bool, String> {
        // A missing value with a reported issue is not ordinary absence. The
        // current storage schema cannot preserve issue metadata, so do not
        // silently turn an invalid or conflicting regional value into a fact.
        if result.issues.iter().any(|issue| {
            matches!(
                issue.field.as_str(),
                "location"
                    | "location.country"
                    | "location.country.code"
                    | "location.time_zone"
                    | "location.time_zone.iana"
            )
        }) {
            return Err("regional data has reported issues".into());
        }
        let millis = result
            .source
            .retrieved_at
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| "invalid observation time")?
            .as_millis();
        let observed_at = i64::try_from(millis).map_err(|_| "invalid observation time")?;
        let observation = Observation {
            ip: result.ip,
            provider: result.source.provider.clone(),
            country: result
                .location
                .country
                .as_ref()
                .and_then(|country| country.code.clone()),
            timezone: result
                .location
                .time_zone
                .as_ref()
                .and_then(|zone| zone.iana.clone()),
            observed_at,
        };
        self.commit(principal, token, &observation)
    }

    pub fn commit(
        &self,
        principal: &UserPrincipal,
        token: &LookupToken,
        result: &Observation,
    ) -> Result<bool, String> {
        let grants = self
            .grants
            .lock()
            .map_err(|_| "source grants unavailable")?;
        let Some(grant) = grants
            .get(&(principal.as_stored().to_string(), token.provider.clone()))
            .filter(|grant| grant.id == token.consent)
        else {
            return Ok(false);
        };
        let state = self
            .state
            .lock()
            .map_err(|_| "observation state unavailable")?;
        if token.connection.principal != principal.as_stored()
            || result.ip != token.connection.ip
            || result.provider != token.provider
            || !state
                .get(&key(principal, token.connection.ip))
                .is_some_and(|a| a.lookup.as_ref() == Some(token))
        {
            return Ok(false);
        }
        let mut db = self
            .db
            .lock()
            .map_err(|_| "observation database unavailable")?;
        // A second SQLite connection can revoke or purge the same choice.
        // Keep the consent check and result CAS in a single write transaction.
        let transaction = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| "observation database unavailable")?;
        if !grant.is_current(&transaction, principal, &token.provider)? {
            return Ok(false);
        }
        let stored = IpInsightRepository::new(&transaction)
            .commit(principal, token.id, result)
            .map_err(|_| "observation database unavailable")?;
        transaction
            .commit()
            .map_err(|_| "observation database unavailable")?;
        Ok(stored)
    }

    /// Boolean means same live connection and IP, not freshness or TTL.
    pub fn last(
        &self,
        principal: &UserPrincipal,
        ip: IpAddr,
    ) -> Result<Option<(Observation, bool)>, String> {
        let state = self
            .state
            .lock()
            .map_err(|_| "observation state unavailable")?;
        let live = state
            .get(&key(principal, ip))
            .filter(|a| a.connection.ip == ip)
            .map(|a| a.connection.id);
        let db = self
            .db
            .lock()
            .map_err(|_| "observation database unavailable")?;
        IpInsightRepository::new(&db)
            .last(principal, ip, live)
            .map_err(|_| "observation database unavailable".into())
    }
}
