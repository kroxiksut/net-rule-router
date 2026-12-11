//! Persistent, per-user IP observations. This module never performs a lookup.
use std::net::IpAddr;

use nrr_domain::user_principal::UserPrincipal;
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{StorageError, StorageResult};

/// A fresh, unpredictable identifier supplied by the coordinator for each
/// connection incarnation, including after a service restart. Never reuse it.
pub type Generation = [u8; 32];

#[derive(Clone, Eq, PartialEq)]
pub struct Observation {
    pub ip: IpAddr,
    pub provider: String,
    pub country: Option<String>,
    pub timezone: Option<String>,
    /// Milliseconds since the Unix epoch when this source was queried.
    pub observed_at: i64,
}

impl std::fmt::Debug for Observation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observation")
            .field("ip", &"[redacted]")
            .finish_non_exhaustive()
    }
}

pub struct IpInsightRepository<'a> {
    conn: &'a Connection,
}

fn personal(principal: &UserPrincipal) -> StorageResult<&str> {
    let value = principal.as_stored();
    if principal.is_baseline() || value.is_empty() || value == UserPrincipal::baseline().as_stored()
    {
        return Err(StorageError::Internal("personal principal required".into()));
    }
    Ok(value)
}

fn family(ip: IpAddr) -> i64 {
    if ip.is_ipv4() {
        4
    } else {
        6
    }
}

fn valid(observation: &Observation) -> bool {
    !observation.provider.is_empty()
        && observation.provider.len() <= 64
        && observation.provider.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
        })
        && observation
            .country
            .as_ref()
            .is_none_or(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()))
        && observation.timezone.as_ref().is_none_or(|s| {
            !s.is_empty()
                && s.len() <= 127
                && s.split('/').all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
                })
        })
        && observation.observed_at >= 0
}

impl<'a> IpInsightRepository<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }

    /// Stored predecessor used for a compare-and-set. This alone does not
    /// attest that the connection is still live after a service restart.
    pub fn predecessor(
        &self,
        principal: &UserPrincipal,
        ip: IpAddr,
    ) -> StorageResult<Option<(Generation, Option<IpAddr>)>> {
        let row: Option<(Vec<u8>, Option<String>)> = self.conn.query_row("SELECT generation, current_ip FROM ip_insight_observations WHERE sid = ?1 AND family = ?2", params![personal(principal)?, family(ip)], |r| Ok((r.get(0)?, r.get(1)?))).optional().map_err(|e| StorageError::Internal(format!("read IP predecessor: {e}")))?;
        row.map(|(bytes, raw_ip)| {
            let token: Generation = bytes
                .try_into()
                .map_err(|_| StorageError::Internal("invalid IP generation".into()))?;
            let current = raw_ip
                .map(|value| {
                    value
                        .parse::<IpAddr>()
                        .map_err(|_| StorageError::Internal("invalid IP predecessor".into()))
                })
                .transpose()?;
            if current.is_some_and(|value| family(value) != family(ip)) {
                return Err(StorageError::Internal(
                    "invalid IP predecessor family".into(),
                ));
            }
            Ok((token, current))
        })
        .transpose()
    }

    /// Begin a lookup only if its predecessor still matches. Every retry uses a fresh generation.
    pub fn begin(
        &self,
        principal: &UserPrincipal,
        ip: IpAddr,
        generation: Generation,
        expected: Option<(Generation, Option<IpAddr>)>,
    ) -> StorageResult<bool> {
        self.begin_for_connection(principal, ip, generation, generation, expected)
    }

    /// Begin a request while retaining the identity of the connection across retries.
    pub fn begin_for_connection(
        &self,
        principal: &UserPrincipal,
        ip: IpAddr,
        generation: Generation,
        connection: Generation,
        expected: Option<(Generation, Option<IpAddr>)>,
    ) -> StorageResult<bool> {
        if generation == [0; 32] || connection == [0; 32] {
            return Err(StorageError::Internal("invalid generation".into()));
        }
        let changed = match expected {
            None => self.conn.execute("INSERT OR IGNORE INTO ip_insight_observations (sid, family, generation, current_ip, connection_generation) VALUES (?1, ?2, ?3, ?4, ?5)", params![personal(principal)?, family(ip), &generation[..], ip.to_string(), &connection[..]]),
            Some((prior, previous_ip)) if prior != generation => self.conn.execute("UPDATE ip_insight_observations SET generation = ?1, current_ip = ?2, connection_generation = ?7 WHERE sid = ?3 AND family = ?4 AND generation = ?5 AND current_ip IS ?6", params![&generation[..], ip.to_string(), personal(principal)?, family(ip), &prior[..], previous_ip.map(|v| v.to_string()), &connection[..]]),
            Some(_) => return Err(StorageError::Internal("generation must change".into())),
        }.map_err(|e| StorageError::Internal(format!("begin IP observation: {e}")))?;
        Ok(changed == 1)
    }

    /// Clear the live IP on loss of the connection. Preserve the last result.
    pub fn invalidate(
        &self,
        principal: &UserPrincipal,
        ip: IpAddr,
        generation: Generation,
    ) -> StorageResult<bool> {
        let changed = self.conn.execute("UPDATE ip_insight_observations SET current_ip = NULL WHERE sid = ?1 AND family = ?2 AND generation = ?3 AND current_ip = ?4", params![personal(principal)?, family(ip), &generation[..], ip.to_string()]).map_err(|e| StorageError::Internal(format!("invalidate IP observation: {e}")))?;
        Ok(changed == 1)
    }

    /// Atomic CAS: stale results cannot overwrite an observation of a newer
    /// incarnation, including one with the same public IP.
    pub fn commit(
        &self,
        principal: &UserPrincipal,
        generation: Generation,
        observation: &Observation,
    ) -> StorageResult<bool> {
        if !valid(observation) {
            return Err(StorageError::Internal("invalid IP observation".into()));
        }
        let changed = self.conn.execute("UPDATE ip_insight_observations SET result_ip = ?1, result_generation = ?2, result_connection_generation = connection_generation, provider = ?3, country = ?4, timezone = ?5, observed_at = ?6 WHERE sid = ?7 AND family = ?8 AND current_ip = ?1 AND generation = ?2 AND result_generation IS NOT ?2", params![observation.ip.to_string(), &generation[..], observation.provider, observation.country, observation.timezone, observation.observed_at, personal(principal)?, family(observation.ip)]).map_err(|e| StorageError::Internal(format!("commit IP observation: {e}")))?;
        Ok(changed == 1)
    }

    /// Last value, marked as belonging to this connection only if the caller
    /// supplies its live token. This does not measure source freshness or TTL.
    pub fn last(
        &self,
        principal: &UserPrincipal,
        ip: IpAddr,
        live: Option<Generation>,
    ) -> StorageResult<Option<(Observation, bool)>> {
        let row: Option<(String, Vec<u8>, String, Option<String>, Option<String>, i64, Option<String>, Vec<u8>, Vec<u8>)> = self.conn.query_row("SELECT result_ip, result_generation, provider, country, timezone, observed_at, current_ip, connection_generation, result_connection_generation FROM ip_insight_observations WHERE sid = ?1 AND family = ?2 AND result_ip IS NOT NULL", params![personal(principal)?, family(ip)], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?))).optional().map_err(|e| StorageError::Internal(format!("read IP observation: {e}")))?;
        row.map(
            |(
                result_ip,
                result_generation,
                provider,
                country,
                timezone,
                observed_at,
                current_ip,
                generation,
                result_connection,
            )| {
                let parsed: IpAddr = result_ip
                    .parse()
                    .map_err(|_| StorageError::Internal("invalid stored IP".into()))?;
                let observation = Observation {
                    ip: parsed,
                    provider,
                    country,
                    timezone,
                    observed_at,
                };
                if family(parsed) != family(ip)
                    || result_generation.len() != 32
                    || generation.len() != 32
                    || result_connection.len() != 32
                    || !valid(&observation)
                    || current_ip.as_ref().is_some_and(|value| {
                        value
                            .parse::<IpAddr>()
                            .map_or(true, |v| family(v) != family(ip))
                    })
                {
                    return Err(StorageError::Internal(
                        "invalid stored IP observation".into(),
                    ));
                }
                let current = parsed == ip
                    && current_ip.as_deref() == Some(result_ip.as_str())
                    && result_connection == generation
                    && live.is_some_and(|token| generation.as_slice() == token);
                Ok((observation, current))
            },
        )
        .transpose()
    }
}
