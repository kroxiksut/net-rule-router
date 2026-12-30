//! production [`RulesProvider`] that reads the
//! currently-active rules revision from `nrr_service_state.db` and
//! projects it into an [`ActiveRulesSnapshot`].
//!
//! ## Decode path
//!
//! 0. A revision mid-activation (`applying_revision_overlay`) wins
//!    over the stored row for its principal.
//! 1. `RevisionsRepository::get_active` → returns the row whose
//!    `status='active'` (at most one — partial unique index on
//!    `revisions.status` enforces the invariant at the SQL layer).
//! 2. Parse the row's `rules_json` blob via [`read_stored_rules`] — wire-shape
//!    sanity check, and a rule on an address that is never a destination is
//!    dropped (every service reader of a stored book reads through it).
//! 3. Decode the wire DTO into a domain
//!    [`RulesRevisionContent`](nrr_domain::rules_revision::RulesRevisionContent)
//!    via [`nrr_domain::rules_json_codec::decode`] — applies the
//!    canonical sort + checks the "≥1 match" invariant.
//! 4. Wrap the resulting [`CanonicalRuleBook`] in an
//!    [`ActiveRulesSnapshot`]. The behaviour mode is not part of it: every
//!    planner takes it from the per-user policy
//!    (`behavior_mode_for_codegen`). The enforcement read leaves out a rule
//!    that denies a protected program or folder or sends one over the
//!    additional route (`protected_rules`), and names it for the Overlaps
//!    screen.
//!
//! Steps 2–4 run once per source: each read checks only the source's identity
//! (overlay blob or active revision id + hash), the subdomain flag and the
//! principal's check verdicts, and serves the kept decode while they are
//! unchanged.
//!
//! ## Error handling
//!
//! Every storage error or codec error degrades to `None` + a
//! `tracing::warn!` log. The orchestrator interprets `None` as "no
//! active rules" — it records the SID and installs zero filters
//! rather than crashing. This matches the trait contract documented
//! in [`crate::per_sid_orchestrator::RulesProvider`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use nrr_domain::rules_json_codec;
use nrr_shared::ipc_payloads::RulesBookSource;
use nrr_shared::rules_json;
use nrr_storage::revisions::{RevisionRecord, RevisionsRepository};
use nrr_storage::BASELINE_PRINCIPAL;
use rusqlite::Connection;

use crate::applying_revision_overlay;
use crate::per_sid_orchestrator::{
    ActiveRulesSnapshot, BookSource, RulesProvider, RulesRead, SourcedRulesSnapshot,
};

/// Production [`RulesProvider`] backed by `nrr_service_state.db`.
///
/// Shares the `Arc<Mutex<Connection>>` with the other production
/// settings providers — the storage layer's WAL mode + the
/// connection's busy_timeout absorb the brief lock contention this
/// adds during orchestrator install/recompile passes.
pub struct ProductionRulesProvider {
    conn: Arc<Mutex<Connection>>,
    // Every DNS query reads the book; decoding it each time is on the traffic
    // path, so the decoded book is kept per principal until its source changes.
    decoded: Mutex<HashMap<String, DecodedRead>>,
    decodes: AtomicU64,
    /// Principals whose book could not be read, with the reason. A book that
    /// does not decode is not "no rules": the last decoded one stays in force
    /// and the health card says so until a read succeeds.
    unreadable: Mutex<HashMap<String, String>>,
    /// Where an unreadable book is reported. Set once, after construction.
    health: std::sync::OnceLock<Arc<crate::health::HealthAggregator>>,
    /// Tells the affected user; shared by every provider of the service.
    notices: Arc<crate::rules_book_notice::RulesBookNotices>,
}

/// The health voice an unreadable book speaks with.
pub const RULES_READ_SOURCE: &str = "rules-read";

/// The start's signing key, which a stored book is checked against before it
/// is enforced. One per process, as the key is.
struct SignatureCheck {
    key: Vec<u8>,
    key_store: Arc<dyn nrr_platform_api::key_store::KeyStore>,
}

static SIGNATURE_CHECK: std::sync::OnceLock<SignatureCheck> = std::sync::OnceLock::new();

/// Makes every provider of this process check a stored book's signature when
/// it decodes it. A second call is ignored.
pub fn install_signature_check(
    key: Vec<u8>,
    key_store: Arc<dyn nrr_platform_api::key_store::KeyStore>,
) {
    let _ = SIGNATURE_CHECK.set(SignatureCheck { key, key_store });
}

/// Whether `revision_id`'s row fails its signature: edited outside the
/// service. An unsigned row (written by a start without a key) is backfilled
/// at the next start, and under an unacknowledged key reset every row fails,
/// which its own alert covers; neither is held back here.
fn stored_book_is_forged(conn: &Connection, revision_id: &str) -> bool {
    let Some(check) = SIGNATURE_CHECK.get() else {
        return false;
    };
    let forged = matches!(
        RevisionsRepository::with_signing_key(conn, check.key.clone()).verify_row_hmac(revision_id),
        Ok(Some(nrr_storage::revision_hmac::HmacVerification::Tampered))
    );
    forged && !crate::tamper_bootstrap::resign_pending(check.key_store.as_ref(), &check.key)
}

/// Every client reads the health answer, so the message counts accounts and
/// names none; who and why go to the log.
fn unreadable_health_message(accounts: usize) -> String {
    format!(
        "{}; the last applied rules stay in force ({accounts} account(s))",
        nrr_shared::ipc_payloads::RULES_BOOK_UNREADABLE
    )
}

/// What a decoded book was built from; any change forces a fresh decode.
#[derive(Clone)]
struct ReadKey {
    source: Source,
    include_subdomains: bool,
    managed_policy_revision: u64,
    /// Generation of the principal's check verdicts (`verify_overlay`).
    verify_generation: u64,
    /// Generation of the sites `site.*` rules were seen under.
    any_zone_generation: u64,
    /// Generation of the confirmed overrides of the protection.
    override_generation: u64,
}

#[derive(Clone)]
enum Source {
    /// Identity is the published blob itself: every publish allocates anew.
    Applying {
        principal: String,
        input: applying_revision_overlay::ApplyingInput,
    },
    Stored {
        principal: String,
        revision_id: String,
        content_hash: String,
    },
}

impl PartialEq for Source {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Applying {
                    principal: a,
                    input: x,
                },
                Self::Applying {
                    principal: b,
                    input: y,
                },
            ) => a == b && Arc::ptr_eq(&x.rules_json, &y.rules_json),
            (
                Self::Stored {
                    principal: a,
                    revision_id: r1,
                    content_hash: h1,
                },
                Self::Stored {
                    principal: b,
                    revision_id: r2,
                    content_hash: h2,
                },
            ) => a == b && r1 == r2 && h1 == h2,
            _ => false,
        }
    }
}

impl PartialEq for ReadKey {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
            && self.include_subdomains == other.include_subdomains
            && self.managed_policy_revision == other.managed_policy_revision
            && self.verify_generation == other.verify_generation
            && self.any_zone_generation == other.any_zone_generation
            && self.override_generation == other.override_generation
    }
}

struct DecodedRead {
    key: ReadKey,
    generation: u64,
    snapshot: Option<ActiveRulesSnapshot>,
    /// Stored rules kept out of `snapshot` by the protection of system
    /// programs and folders.
    withheld: Vec<nrr_domain::protected_places::ProtectedRule>,
    /// When the earliest confirmation this decode honoured ends: from then on
    /// the decode is stale, whether or not the confirmation's timer ran.
    stale_at_ms: Option<i64>,
}

// Several production providers may share the same DB. Their decode identities
// must not collide merely because each instance starts its own decode count.
static NEXT_DECODE_GENERATION: AtomicU64 = AtomicU64::new(1);
static MANAGED_POLICY_CHANGES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn note_managed_policy_changed() {
    MANAGED_POLICY_CHANGES.fetch_add(1, Ordering::AcqRel);
}

fn sourced_snapshot(
    snapshot: ActiveRulesSnapshot,
    key: &ReadKey,
    generation: u64,
) -> SourcedRulesSnapshot {
    let source = if applying_revision_overlay::previewing() {
        // A thread-local preflight is not the stored or applying policy.
        BookSource::Untracked
    } else {
        match &key.source {
            Source::Applying { principal, input } => BookSource::Applying {
                owner: principal.clone(),
                generation,
                activation: input.activation.as_deref().cloned(),
            },
            Source::Stored {
                principal,
                revision_id,
                content_hash,
            } => BookSource::Stored {
                owner: principal.clone(),
                revision_id: revision_id.clone(),
                content_hash: content_hash.clone(),
                include_subdomains: key.include_subdomains,
                verify_generation: key.verify_generation,
                any_zone_generation: key.any_zone_generation,
                override_generation: key.override_generation,
            },
        }
    };
    SourcedRulesSnapshot {
        snapshot,
        source,
        decode_generation: generation,
    }
}

impl ProductionRulesProvider {
    /// Read a signed book for plan capture without changing configuration,
    /// publishing health or populating the enforcement cache.
    pub fn read_signed_book_for_capture(
        &self,
        principal: &str,
        configuration: &nrr_domain::managed_policy::ManagedPolicyConfiguration,
    ) -> Result<SignedBookForCapture, String> {
        let check = SIGNATURE_CHECK
            .get()
            .ok_or("managed policy capture requires a revision signing key")?;
        let guard = self
            .conn
            .lock()
            .map_err(|_| "the state database is unavailable")?;
        signed_book_for_configuration(&guard, principal, configuration, &check.key)
    }

    /// `for_enforcement` widens the book (subdomain coverage) and uses the
    /// decode cache; a writer gets the book exactly as stored.
    fn read_rules(&self, principal: &str, for_enforcement: bool) -> Option<ActiveRulesSnapshot> {
        match self.read_rules_outcome(principal, for_enforcement) {
            RulesRead::Rules(snapshot) => Some(snapshot),
            RulesRead::NoPolicy => None,
            // A reader that only looks (seeding, observation) keeps working on
            // the last decoded book; a writer gets nothing, since writing a
            // widened book back would store rules the user never wrote.
            RulesRead::Unreadable(_)
                if for_enforcement && !applying_revision_overlay::previewing() =>
            {
                self.decoded
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(principal)
                    .and_then(|d| d.snapshot.clone())
            }
            RulesRead::Unreadable(_) => None,
        }
    }

    /// Record that `principal`'s book could not be read, and say so once.
    fn unreadable<T>(&self, principal: &str, reason: String) -> RulesRead<T> {
        if applying_revision_overlay::previewing() {
            return RulesRead::Unreadable(reason);
        }
        let (first, accounts) = {
            let mut map = self
                .unreadable
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let first = map.insert(principal.to_owned(), reason.clone()).is_none();
            (first, map.len())
        };
        if first {
            tracing::error!(
                target: "nrr::rules-provider",
                msg_key = "prod-rules-book-unreadable",
                principal = %principal,
                reason = %reason,
                "the rule book could not be read — the last applied set stays in force until it can",
            );
        }
        if let Some(health) = self.health.get() {
            health.record_as(
                RULES_READ_SOURCE,
                crate::health::HealthComponent::Policy,
                crate::state::ServiceHealthSeverity::Degraded,
                unreadable_health_message(accounts),
            );
        }
        RulesRead::Unreadable(reason)
    }

    /// The stored book itself does not decode (damaged row, newer format):
    /// unlike a database error, that is the user's news, not only health's.
    fn undecodable<T>(&self, principal: &str, reason: String) -> RulesRead<T> {
        if applying_revision_overlay::previewing() {
            return RulesRead::Unreadable(reason);
        }
        // Every time, not on this provider's first: another one may have seen
        // the book read in between.
        self.notices.raise(principal);
        self.unreadable(principal, reason)
    }

    /// A read that reached a verdict clears the record a failed one left.
    fn readable(&self, principal: &str) {
        if applying_revision_overlay::previewing() {
            return;
        }
        // Before the early return: the failure may have been another
        // provider's.
        self.notices.clear(principal);
        let (was, left) = {
            let mut map = self
                .unreadable
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let was = map.remove(principal);
            (was, map.len())
        };
        if was.is_none() {
            return;
        }
        tracing::info!(
            target: "nrr::rules-provider",
            msg_key = "prod-rules-book-readable-again",
            principal = %principal,
            "the rule book reads again",
        );
        let Some(health) = self.health.get() else {
            return;
        };
        if left == 0 {
            health.clear_as(RULES_READ_SOURCE, crate::health::HealthComponent::Policy);
        } else {
            health.record_as(
                RULES_READ_SOURCE,
                crate::health::HealthComponent::Policy,
                crate::state::ServiceHealthSeverity::Degraded,
                unreadable_health_message(left),
            );
        }
    }

    /// Where the health card hears about an unreadable book.
    pub fn set_health(&self, health: Arc<crate::health::HealthAggregator>) {
        let _ = self.health.set(health);
    }

    /// `for_enforcement` widens the book (subdomain coverage) and uses the
    /// decode cache; a writer gets the book exactly as stored. Tells "no
    /// policy" from "could not read": only the first may remove enforcement.
    fn read_rules_outcome(&self, principal: &str, for_enforcement: bool) -> RulesRead {
        self.read_rules_outcome_as(principal, for_enforcement, |snapshot, _, _| snapshot)
    }

    fn read_rules_with_source_outcome(
        &self,
        principal: &str,
        for_enforcement: bool,
    ) -> RulesRead<SourcedRulesSnapshot> {
        self.read_rules_outcome_as(principal, for_enforcement, sourced_snapshot)
    }

    // Unsourced readers include every DNS query. They must not allocate three
    // identity strings just to discard them; both APIs still share ONE read.
    fn read_rules_outcome_as<T>(
        &self,
        principal: &str,
        for_enforcement: bool,
        wrap: impl FnOnce(ActiveRulesSnapshot, &ReadKey, u64) -> T,
    ) -> RulesRead<T> {
        let preview = applying_revision_overlay::previewing();
        let guard = match self.conn.lock() {
            Ok(g) => g,
            Err(_) => {
                return self.unreadable(principal, "state DB mutex poisoned".to_owned());
            }
        };
        let configuration = match crate::managed_policy_authority::load(&guard) {
            Ok(configuration) => configuration,
            Err(error) => return self.unreadable(principal, error),
        };
        let policy_principal = crate::managed_policy_authority::effective_principal(
            configuration.configuration(),
            principal,
        );
        let managed_subject =
            configuration.enabled() && !principal.is_empty() && principal != BASELINE_PRINCIPAL;
        let repo = RevisionsRepository::new(&guard);
        // A revision mid-activation wins over the stored pointer, which still
        // names the previous one until phase 3a commits.
        let resolve = |p: &str| -> Result<Option<Source>, String> {
            if let Some(input) = applying_revision_overlay::applying_input_for(&guard, p) {
                return Ok(Some(Source::Applying {
                    principal: p.to_owned(),
                    input,
                }));
            }
            match repo.active_identity_for(p) {
                Ok(found) => Ok(found.map(|(revision_id, content_hash)| Source::Stored {
                    principal: p.to_owned(),
                    revision_id,
                    content_hash,
                })),
                Err(e) => Err(format!("revisions.get_active_for({p}): {e}")),
            }
        };
        let source = match resolve(policy_principal) {
            Ok(Some(s)) => s,
            // No own revision → read through to the baseline principal.
            Ok(None) if policy_principal != BASELINE_PRINCIPAL => match resolve(BASELINE_PRINCIPAL)
            {
                Ok(Some(s)) => s,
                Ok(None) if managed_subject => {
                    return self
                        .unreadable(principal, "the managed policy has no readable book".into())
                }
                Ok(None) => {
                    self.readable(principal);
                    return RulesRead::NoPolicy;
                }
                Err(e) => return self.unreadable(principal, e),
            },
            Ok(None) => {
                self.readable(principal);
                return RulesRead::NoPolicy;
            }
            Err(e) => return self.unreadable(principal, e),
        };
        // Coverage belongs to the policy; route verdicts belong to the subject.
        let verify = for_enforcement.then(|| crate::verify_overlay::moved_for(principal));
        let include_subdomains = if for_enforcement {
            match nrr_storage::route_bindings::RouteBindingsRepository::new(&guard)
                .load_for_sid(policy_principal)
            {
                Ok(record) => record.include_subdomains,
                Err(error) if managed_subject => {
                    return self.unreadable(principal, error.to_string())
                }
                Err(_) => false,
            }
        } else {
            false
        };
        let key = ReadKey {
            source,
            include_subdomains,
            managed_policy_revision: configuration.revision(),
            verify_generation: verify.as_ref().map_or(0, |(generation, _)| *generation),
            any_zone_generation: if for_enforcement {
                crate::any_zone_sites::generation()
            } else {
                0
            },
            override_generation: if for_enforcement {
                crate::override_grants::generation()
            } else {
                0
            },
        };
        let mut decoded = self.decoded.lock().unwrap_or_else(PoisonError::into_inner);
        let now = crate::timed_window::now_ms();
        if let Some(hit) = decoded.get(principal).filter(|d| {
            !preview && for_enforcement && d.key == key && d.stale_at_ms.is_none_or(|at| now < at)
        }) {
            // A kept decode of the source in place is a good read too; asked
            // only while someone's book is listed, so a hit stays lock-free.
            if self.notices.any() {
                self.readable(principal);
            }
            return match hit.snapshot.clone() {
                Some(snapshot) => RulesRead::Rules(wrap(snapshot, &hit.key, hit.generation)),
                None => RulesRead::NoPolicy,
            };
        }
        let generation = if preview {
            0
        } else {
            self.decodes.fetch_add(1, Ordering::Relaxed);
            NEXT_DECODE_GENERATION.fetch_add(1, Ordering::Relaxed)
        };
        let (key, bare) = match key.source {
            Source::Applying {
                input: applying_revision_overlay::ApplyingInput { ref rules_json, .. },
                ..
            } => {
                let bare = decode_rules_snapshot(rules_json, "applying-revision");
                (key, bare)
            }
            Source::Stored {
                principal: ref p, ..
            } => match repo.get_active_for(p) {
                // Held as unreadable, not as no rules: the installed set stays
                // until the integrity watch rolls the row back.
                Ok(Some(record))
                    if for_enforcement && stored_book_is_forged(&guard, &record.revision_id) =>
                {
                    return self.unreadable(
                        principal,
                        format!(
                            "the stored rule book {} does not match its signature",
                            record.revision_id
                        ),
                    );
                }
                // Keyed by the row actually decoded: another connection may
                // have switched the active revision since the identity read.
                Ok(Some(record)) => (
                    ReadKey {
                        source: Source::Stored {
                            principal: p.clone(),
                            revision_id: record.revision_id.clone(),
                            content_hash: record.content_hash.clone(),
                        },
                        include_subdomains: key.include_subdomains,
                        managed_policy_revision: key.managed_policy_revision,
                        verify_generation: key.verify_generation,
                        any_zone_generation: key.any_zone_generation,
                        override_generation: key.override_generation,
                    },
                    Self::snapshot_from_record(&record),
                ),
                Ok(None) if managed_subject => {
                    return self.unreadable(
                        principal,
                        "the managed policy book disappeared during its read".into(),
                    )
                }
                Ok(None) => {
                    self.readable(principal);
                    return RulesRead::NoPolicy;
                }
                Err(e) => {
                    return self
                        .unreadable(principal, format!("revisions.get_active_for({p}): {e}"));
                }
            },
        };
        // A book that exists but does not decode: the detail is already in
        // the log, the verdict is what matters here.
        let Some(mut snapshot) = bare else {
            return self.undecodable(
                principal,
                "the stored rule book did not decode (newer schema or damaged row)".to_owned(),
            );
        };
        self.readable(principal);
        // Subdomain coverage (ON by default) widens only this enforcement read,
        // NEVER the stored/hashed rule book the drift detector hashes bare; a
        // storage error reads as OFF (the narrow book, never a guess).
        // `?` rules are routes of their own set, or of the other one under
        // a verdict; before the widening, so a twin lands with its rule.
        if let Some((_, moved)) = verify.as_ref() {
            snapshot.rule_book = snapshot.rule_book.with_verify_effective(moved);
        }
        if for_enforcement && managed_subject {
            snapshot.rule_book =
                crate::managed_policy_authority::without_temporary_overrides(snapshot.rule_book);
        }
        if key.include_subdomains {
            snapshot.rule_book = snapshot.rule_book.with_subdomain_coverage();
        }
        if !for_enforcement {
            return RulesRead::Rules(wrap(snapshot, &key, generation));
        }
        // After the coverage, so a `*.` twin of an exact rule counts as naming
        // its zone outright.
        snapshot.rule_book = crate::any_zone_sites::expand(snapshot.rule_book);
        // A stored rule that denies a system program, or sends one over the
        // additional route, stays in the book and out of enforcement.
        let (book, withheld) = crate::protected_rules::withhold_for(principal, snapshot.rule_book);
        snapshot.rule_book = book;
        if preview {
            return RulesRead::Rules(wrap(snapshot, &key, generation));
        }
        let changed = decoded
            .get(principal)
            .is_none_or(|previous| previous.withheld != withheld);
        if changed {
            crate::protected_rules::report_withheld(principal, &withheld);
        }
        let cached_snapshot = snapshot.clone();
        let sourced = wrap(snapshot, &key, generation);
        decoded.insert(
            principal.to_owned(),
            DecodedRead {
                key,
                generation,
                snapshot: Some(cached_snapshot),
                withheld,
                stale_at_ms: crate::override_grants::earliest_end_for(principal),
            },
        );
        RulesRead::Rules(sourced)
    }

    pub fn new(conn: Arc<Mutex<Connection>>) -> Self {
        Self {
            conn,
            decoded: Mutex::new(HashMap::new()),
            decodes: AtomicU64::new(0),
            unreadable: Mutex::new(HashMap::new()),
            health: std::sync::OnceLock::new(),
            notices: Arc::clone(crate::rules_book_notice::service()),
        }
    }

    /// Name the exact stored or applying book decoded under this read.
    pub(crate) fn stored_with_revision_for(
        &self,
        principal: &str,
    ) -> Option<(ActiveRulesSnapshot, String)> {
        let guard = self.conn.lock().ok()?;
        let book = book_in_force_for(&guard, principal).ok()??;
        let snapshot = decode_rules_snapshot(&book.rules_json, book.origin())?;
        let revision = book
            .revision_id
            .clone()
            .unwrap_or_else(|| format!("applying:{}", base_revision_of(Some(&book))));
        Some((snapshot, revision))
    }

    /// Report to `notices` instead of the service's registry.
    #[must_use]
    pub fn with_notices(
        mut self,
        notices: Arc<crate::rules_book_notice::RulesBookNotices>,
    ) -> Self {
        self.notices = notices;
        self
    }

    #[cfg(test)]
    fn decode_count(&self) -> u64 {
        self.decodes.load(Ordering::Relaxed)
    }

    /// Decode one active `revisions` row into an [`ActiveRulesSnapshot`].
    /// Returns `None` (with a `tracing::warn!`) on any parse/codec failure.
    fn snapshot_from_record(record: &RevisionRecord) -> Option<ActiveRulesSnapshot> {
        decode_rules_snapshot(&record.rules_json, &record.revision_id)
    }
}

/// decode a canonical rules-JSON blob into an
/// [`ActiveRulesSnapshot`], the SAME wire-parse + domain-codec path
/// `ProductionRulesProvider` runs on an active `revisions` row. Used by the
/// activation dispatcher to apply the revision content it was HANDED (the
/// active pointer is not committed yet at dispatch time). `origin` labels the
/// warn logs (a revision id at the provider, a correlation hint at the
/// dispatcher). Returns `None` (with a `tracing::warn!`) on any failure.
pub fn decode_rules_snapshot(rules_json: &str, origin: &str) -> Option<ActiveRulesSnapshot> {
    // Wire-layer parse: the JSON string must be a canonical-wire
    // `CanonicalRulesJsonV1`.
    let dto = match read_stored_rules(rules_json, origin) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(
                target: "nrr::rules-provider",
                msg_key = "prod-rules-json-parse-failed",
                error = %e,
                origin = %origin,
                "canonical rules-json parse failed; treating as no active rules",
            );
            return None;
        }
    };
    // Domain decode: schema_version check, IPv4 parse, "≥1 match"
    // invariant. Failures here are typically caused by a bumped
    // schema version on a downgrade path — log and degrade.
    let content =
        match rules_json_codec::decode(dto, nrr_domain::rules_file::HostPlatform::compiled()) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(
                    target: "nrr::rules-provider",
                    msg_key = "prod-rules-codec-decode-failed",
                    error = %e,
                    origin = %origin,
                    "rules-json codec decode failed; treating as no active rules",
                );
                return None;
            }
        };
    crate::production_mutation_executor::report_unrecognized_rules(
        rules_json,
        content.unrecognized.len(),
        "",
    );
    if !content.inactive.is_empty() && first_report_of(rules_json) {
        report_inactive_rules(content.inactive.len(), origin);
    }
    Some(ActiveRulesSnapshot {
        rule_book: content.rule_book,
    })
}

/// A stored rule book as every service reader reads it. A rule no book may
/// apply stays in it: the decoder keeps it aside, unapplied, and the rules
/// list shows it as not working until the user deletes it.
pub(crate) fn read_stored_rules(
    rules_json: &str,
    _origin: &str,
) -> Result<rules_json::CanonicalRulesJsonV1, rules_json::RulesJsonCodecError> {
    rules_json::from_canonical_string(rules_json)
}

/// The stored rules `principal` is under right now, as they were stored.
pub(crate) struct BookInForce {
    /// `None` for a revision mid-activation, which has no committed row yet.
    pub(crate) revision_id: Option<String>,
    pub(crate) rules_json: String,
    pub(crate) source: RulesBookSource,
}

impl BookInForce {
    /// What a decode failure is logged under.
    pub(crate) fn origin(&self) -> &str {
        self.revision_id.as_deref().unwrap_or("applying-revision")
    }
}

/// The book `principal` is under right now, resolved as every reader resolves
/// it: a revision mid-activation, then their own active revision, then the
/// baseline. `Ok(None)` when there is none; a storage error is not "none".
pub(crate) fn book_in_force_for(
    guard: &Connection,
    principal: &str,
) -> Result<Option<BookInForce>, String> {
    let configuration = crate::managed_policy_authority::load(guard)?;
    book_for_configuration(guard, principal, configuration.configuration())
}

/// Read the effective book selected by an explicit configuration, without
/// publishing that configuration or touching the enforcement cache.
pub(crate) fn book_for_configuration(
    guard: &Connection,
    principal: &str,
    configuration: &nrr_domain::managed_policy::ManagedPolicyConfiguration,
) -> Result<Option<BookInForce>, String> {
    let policy_principal =
        crate::managed_policy_authority::effective_principal(configuration, principal);
    let managed_consumer = policy_principal != principal;
    let principal = policy_principal;
    let repo = RevisionsRepository::new(guard);
    let read = |p: &str| -> Result<Option<BookInForce>, String> {
        if let Some(json) = applying_revision_overlay::applying_for(guard, p) {
            return Ok(Some(BookInForce {
                revision_id: None,
                rules_json: json.to_string(),
                source: RulesBookSource::Applying,
            }));
        }
        repo.get_active_for(p)
            .map(|found| {
                found.map(|record| BookInForce {
                    revision_id: Some(record.revision_id),
                    rules_json: record.rules_json,
                    source: if principal.is_empty() {
                        RulesBookSource::Unknown
                    } else if configuration.enabled() && principal != BASELINE_PRINCIPAL {
                        RulesBookSource::Managed
                    } else if p == BASELINE_PRINCIPAL {
                        RulesBookSource::Baseline
                    } else {
                        RulesBookSource::Caller
                    },
                })
            })
            .map_err(|e| format!("revisions.get_active_for({p}): {e}"))
    };
    let book = match read(principal)? {
        Some(book) => Ok(Some(book)),
        None if principal != BASELINE_PRINCIPAL => read(BASELINE_PRINCIPAL),
        None => Ok(None),
    }?;
    if managed_consumer && book.is_none() {
        return Err("the managed policy has no readable book".into());
    }
    Ok(book)
}

/// Committed rule bytes and the verified revision that supplied them.
pub struct SignedBookForCapture {
    pub revision_id: String,
    pub rules_json: String,
}

/// Effective enforcement inputs derived from a signed committed book in the
/// caller's SQLite snapshot. No enforcement cache or notices are updated.
pub(crate) struct CapturedRules {
    pub effective_principal: String,
    pub book_owner: String,
    pub revision_id: String,
    pub rules: ActiveRulesSnapshot,
    pub baseline: bool,
}

pub(crate) fn capture_signing_key() -> Result<&'static [u8], String> {
    SIGNATURE_CHECK
        .get()
        .map(|check| check.key.as_slice())
        .ok_or_else(|| "managed policy capture requires a revision signing key".into())
}

pub(crate) fn rules_in_snapshot(
    conn: &Connection,
    subject: &str,
    configuration: &nrr_domain::managed_policy::ManagedPolicyConfiguration,
    key: &[u8],
) -> Result<CapturedRules, String> {
    use nrr_storage::revision_hmac::HmacVerification;
    use nrr_storage::route_bindings::RouteBindingsRepository;

    let owner = crate::managed_policy_authority::effective_principal(configuration, subject);
    let repo = RevisionsRepository::new(conn);
    let baseline = owner == BASELINE_PRINCIPAL
        || repo
            .active_identity_for(owner)
            .map_err(|e| e.to_string())?
            .is_none();
    let book_owner = if baseline { BASELINE_PRINCIPAL } else { owner };
    if applying_revision_overlay::previewing()
        || applying_revision_overlay::applying_for(conn, owner).is_some()
        || applying_revision_overlay::applying_for(conn, book_owner).is_some()
    {
        return Err("a book is being activated".into());
    }
    let book = book_for_configuration(conn, subject, configuration)?
        .ok_or("the selected policy has no readable book")?;
    let revision_id = book
        .revision_id
        .ok_or("a book mid-activation cannot be captured")?;
    let verification = RevisionsRepository::with_signing_key(conn, key.to_vec())
        .verify_row_hmac(&revision_id)
        .map_err(|e| e.to_string())?;
    if verification != Some(HmacVerification::Verified) {
        return Err("the selected policy book signature is not verified".into());
    }
    let dto = read_stored_rules(&book.rules_json, &revision_id).map_err(|e| e.to_string())?;
    let content = rules_json_codec::decode(dto, nrr_domain::rules_file::HostPlatform::compiled())
        .map_err(|e| e.to_string())?;
    let mut rule_book = content.rule_book;
    // Any-zone expansion uses a global live DNS source. Refuse until it can
    // be supplied as an immutable, independently revalidated input.
    if rule_book.has_any_zone_rules() {
        return Err("any-zone rules cannot be captured without a frozen DNS source".into());
    }
    let (_, moved) = crate::verify_overlay::moved_for(subject);
    rule_book = rule_book.with_verify_effective(&moved);
    if configuration.enabled() && !subject.is_empty() && subject != BASELINE_PRINCIPAL {
        rule_book = crate::managed_policy_authority::without_temporary_overrides(rule_book);
    }
    let include_subdomains = RouteBindingsRepository::new(conn)
        .load_for_sid(owner)
        .map_err(|e| e.to_string())?
        .include_subdomains;
    if include_subdomains {
        rule_book = rule_book.with_subdomain_coverage();
    }
    let (rule_book, _) = crate::protected_rules::withhold_for(subject, rule_book);
    Ok(CapturedRules {
        effective_principal: owner.to_owned(),
        book_owner: book_owner.to_owned(),
        revision_id,
        rules: ActiveRulesSnapshot { rule_book },
        baseline,
    })
}

fn signed_book_for_configuration(
    conn: &Connection,
    principal: &str,
    configuration: &nrr_domain::managed_policy::ManagedPolicyConfiguration,
    key: &[u8],
) -> Result<SignedBookForCapture, String> {
    use nrr_storage::revision_hmac::HmacVerification;
    use rusqlite::{Transaction, TransactionBehavior};

    // Both storage reads must share one SQLite snapshot. A process could
    // otherwise verify a different row from the one whose bytes it captured.
    let read = Transaction::new_unchecked(conn, TransactionBehavior::Deferred)
        .map_err(|error| error.to_string())?;
    let book = book_for_configuration(&read, principal, configuration)?
        .ok_or("the selected policy has no readable book")?;
    let revision_id = book
        .revision_id
        .ok_or("a book mid-activation cannot be captured")?;
    let verification = RevisionsRepository::with_signing_key(&read, key.to_vec())
        .verify_row_hmac(&revision_id)
        .map_err(|error| error.to_string())?;
    if verification != Some(HmacVerification::Verified) {
        return Err("the selected policy book signature is not verified".into());
    }
    read.commit().map_err(|error| error.to_string())?;
    Ok(SignedBookForCapture {
        revision_id,
        rules_json: book.rules_json,
    })
}

/// Moves whenever an input the enforcement books are read with moves, from
/// in-memory counters alone: every activation publishes and withdraws the
/// applying overlay, and check verdicts, confirmations and `site.*` twins
/// change a book with no activation. A reader on a hot path checks a
/// remembered book against it instead of taking the store's lock.
#[must_use]
pub fn books_stamp() -> u64 {
    [
        crate::applying_revision_overlay::changes(),
        crate::verify_overlay::changes(),
        crate::override_grants::pass_generation(),
        crate::any_zone_sites::generation(),
        MANAGED_POLICY_CHANGES.load(Ordering::Acquire),
    ]
    .into_iter()
    .fold(0u64, |stamp, part| {
        stamp.wrapping_mul(0x0000_0100_0000_01B3).wrapping_add(part)
    })
}

/// How a writer names the rules it built from (`base-revision`): the digest
/// of the stored bytes in force, `""` for none. Taken from the bytes, not a
/// stored hash, so a revision mid-activation is named like a committed one.
pub(crate) fn base_revision_of(book: Option<&BookInForce>) -> String {
    use sha2::{Digest, Sha256};
    book.map_or_else(String::new, |book| {
        format!("{:x}", Sha256::digest(book.rules_json.as_bytes()))
    })
}

/// The base a write by `principal` is checked against right now.
pub(crate) fn base_revision_for(guard: &Connection, principal: &str) -> Result<String, String> {
    book_in_force_for(guard, principal).map(|book| base_revision_of(book.as_ref()))
}

/// [`book_in_force_for`] read through [`read_stored_rules`]. `None` when there
/// is none, it does not read, or storage failed.
pub(crate) fn stored_book_in_force_for(
    guard: &Connection,
    principal: &str,
) -> Option<rules_json::CanonicalRulesJsonV1> {
    let book = book_in_force_for(guard, principal).ok()??;
    read_stored_rules(&book.rules_json, book.origin()).ok()
}

/// The one line saying stored rules no book may apply are kept but not applied.
fn report_inactive_rules(kept: usize, origin: &str) {
    tracing::warn!(
        target: "nrr::rules-provider",
        msg_key = "stored-rules-not-applied",
        kept,
        origin = %origin,
        "stored rules no rule set may apply are kept and not applied",
    );
}

/// Every reader of one stored book would repeat the line: once per book per run.
fn first_report_of(rules_json: &str) -> bool {
    use std::collections::HashSet;
    use std::hash::{Hash, Hasher};
    static REPORTED: std::sync::OnceLock<Mutex<HashSet<u64>>> = std::sync::OnceLock::new();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    rules_json.hash(&mut hasher);
    let mut reported = REPORTED
        .get_or_init(Mutex::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if reported.len() >= 64 {
        reported.clear();
    }
    reported.insert(hasher.finish())
}

impl RulesProvider for ProductionRulesProvider {
    fn rules_read_with_source_for(&self, principal: &str) -> RulesRead<SourcedRulesSnapshot> {
        self.read_rules_with_source_outcome(principal, true)
    }
    fn active_rules(&self) -> Option<ActiveRulesSnapshot> {
        // Back-compat: the no-principal entry point reads the baseline
        // principal's active revision.
        self.active_rules_for(BASELINE_PRINCIPAL)
    }

    /// the active rules for one `principal`, with
    /// **lazy divergence (read-through to baseline)**: if the principal
    /// has no active revision of its own it inherits the admin-managed
    /// baseline live. A user only diverges once they edit (which
    /// materialises their own active revision under their SID); until
    /// then they track baseline automatically with no copied rows. This
    /// is the resolution to the "seed-on-first-use trigger" open
    /// question — there is no separate seed step.
    fn active_rules_for(&self, principal: &str) -> Option<ActiveRulesSnapshot> {
        self.read_rules(principal, true)
    }

    fn rules_read_for(&self, principal: &str) -> RulesRead {
        self.read_rules_outcome(principal, true)
    }

    fn stored_rules_for(&self, principal: &str) -> Option<ActiveRulesSnapshot> {
        self.read_rules(principal, false)
    }

    fn stored_book_for_review(&self, principal: &str) -> Result<(Option<String>, String), String> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| "state DB mutex poisoned".to_owned())?;
        let book = book_in_force_for(&guard, principal)?;
        let base = base_revision_of(book.as_ref());
        if let Some(book) = book.as_ref() {
            read_stored_rules(&book.rules_json, book.origin())
                .map_err(|error| error.to_string())?;
        }
        let stored = book.map(|book| book.rules_json);
        Ok((stored, base))
    }

    fn rules_are_baseline_for(&self, principal: &str) -> bool {
        if principal == BASELINE_PRINCIPAL {
            return true;
        }
        // Unreadable: the user's own scope is the smaller blast radius.
        let Ok(guard) = self.conn.lock() else {
            return false;
        };
        let Ok(configuration) = crate::managed_policy_authority::load(&guard) else {
            return false;
        };
        let principal = crate::managed_policy_authority::effective_principal(
            configuration.configuration(),
            principal,
        );
        applying_revision_overlay::applying_for(&guard, principal).is_none()
            && matches!(
                RevisionsRepository::new(&guard).active_identity_for(principal),
                Ok(None)
            )
    }

    fn base_revision_for(&self, principal: &str) -> Option<String> {
        let guard = self.conn.lock().ok()?;
        base_revision_for(&guard, principal).ok()
    }

    /// From the last enforcement read: the planners ask right after one.
    fn withheld_rules_for(
        &self,
        principal: &str,
    ) -> Vec<nrr_domain::protected_places::ProtectedRule> {
        self.decoded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(principal)
            .map(|read| read.withheld.clone())
            .unwrap_or_default()
    }

    fn stored_revision_for(&self, principal: &str) -> Option<String> {
        let guard = self.conn.lock().ok()?;
        let configuration = crate::managed_policy_authority::load(&guard).ok()?;
        let principal = crate::managed_policy_authority::effective_principal(
            configuration.configuration(),
            principal,
        );
        let repo = RevisionsRepository::new(&guard);
        // Outer `None`: no stable name. A revision mid-activation is known by
        // its published blob alone, and a failed read names nothing.
        let name = |p: &str| -> Option<Option<String>> {
            if applying_revision_overlay::applying_for(&guard, p).is_some() {
                return None;
            }
            let found = repo.active_identity_for(p).ok()?;
            Some(
                found
                    .map(|(revision_id, content_hash)| format!("{p}:{revision_id}:{content_hash}")),
            )
        };
        match name(principal)? {
            Some(own) => Some(own),
            None if principal != BASELINE_PRINCIPAL => name(BASELINE_PRINCIPAL)?,
            None => None,
        }
    }
}

/// The per-SID `include_subdomains` flag, shared with the activation dispatcher
/// so a snapshot decoded from dispatched rules-JSON gets the SAME subdomain
/// widening `active_rules_for` applies. ON by default; degrades to `false` on a
/// storage error.
pub fn include_subdomains_for(guard: &Connection, principal: &str) -> bool {
    let Ok(configuration) = crate::managed_policy_authority::load(guard) else {
        return false;
    };
    let principal = crate::managed_policy_authority::effective_principal(
        configuration.configuration(),
        principal,
    );
    include_subdomains_for_owner(guard, principal)
}

fn include_subdomains_for_owner(guard: &Connection, principal: &str) -> bool {
    nrr_storage::route_bindings::RouteBindingsRepository::new(guard)
        .load_for_sid(principal)
        .map(|p| p.include_subdomains)
        .unwrap_or(false)
}

/// Whether `record`'s leak protection keeps everything off the main
/// connection ("everything", or "routed sites" under the additional default
/// route): the service's own checks then never name a held site there.
pub fn keeps_names_off_main(record: &nrr_storage::route_bindings::RoutePolicyRecord) -> bool {
    use std::str::FromStr;
    let mode = nrr_domain::RouteBehaviorMode::from_str(record.mode.slug())
        .unwrap_or(nrr_domain::RouteBehaviorMode::PreferSecondaryWhenAvailable);
    record.leak_protection.effective(mode) == nrr_domain::LeakProtection::Everything
}

/// [`keeps_names_off_main`] for `principal`; a policy that cannot be read
/// keeps them off.
pub fn keeps_names_off_main_for(guard: &Connection, principal: &str) -> bool {
    let Ok(configuration) = crate::managed_policy_authority::load(guard) else {
        return true;
    };
    let principal = crate::managed_policy_authority::effective_principal(
        configuration.configuration(),
        principal,
    );
    nrr_storage::route_bindings::RouteBindingsRepository::new(guard)
        .load_for_sid(principal)
        .map_or(true, |record| keeps_names_off_main(&record))
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use nrr_storage::migration::SqliteMigrationRunner;
    use nrr_storage::repository::MigrationRunner;

    /// Build a state-DB connection with the v7 schema applied.
    pub(crate) fn make_state_conn() -> Arc<Mutex<Connection>> {
        let conn = Connection::open_in_memory().expect("open in-memory");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate");
        Arc::new(Mutex::new(runner.into_connection()))
    }

    #[test]
    fn review_read_refuses_corrupt_rules_instead_of_reporting_an_empty_book() {
        let conn = make_state_conn();
        insert_active_revision(&conn, "not valid rules json");
        let provider = ProductionRulesProvider::new(conn);

        assert!(provider.stored_book_for_review("S-1-5-21-test").is_err());
    }

    #[test]
    fn review_read_distinguishes_an_absent_book_from_a_stored_book() {
        let conn = make_state_conn();
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));
        let (book, base) = provider.stored_book_for_review("S-1-5-21-test").unwrap();
        assert!(book.is_none());
        assert!(base.is_empty());

        insert_active_revision(&conn, &single_rule_json("203.0.113.7"));
        let (book, base) = provider.stored_book_for_review("S-1-5-21-test").unwrap();
        assert!(book.is_some());
        assert!(!base.is_empty());
    }

    #[test]
    fn review_read_preserves_fields_from_a_newer_writer() {
        let conn = make_state_conn();
        let mut book: serde_json::Value =
            serde_json::from_str(&single_rule_json("203.0.113.8")).unwrap();
        book["primary"][0]["future-display-data"] = serde_json::json!({"value": "kept"});
        let raw = serde_json::to_string(&book).unwrap();
        insert_active_revision(&conn, &raw);

        let provider = ProductionRulesProvider::new(conn);
        let (stored, _) = provider.stored_book_for_review("S-1-5-21-test").unwrap();
        assert_eq!(stored.as_deref(), Some(raw.as_str()));
    }

    #[test]
    fn sourced_read_names_the_baseline_owner_not_the_consumer_and_survives_replacement() {
        use crate::per_sid_orchestrator::BookSource;
        let conn = make_state_conn();
        insert_active_revision(&conn, &single_rule_json("203.0.113.5"));
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));
        let RulesRead::Rules(first) = provider.rules_read_with_source_for("S-consumer") else {
            panic!("readable baseline");
        };
        assert!(
            matches!(&first.source, BookSource::Stored { owner, revision_id, content_hash, .. }
            if owner == BASELINE_PRINCIPAL && revision_id == "rev-test-001" && content_hash == "abc")
        );
        let RulesRead::Rules(cached) = provider.rules_read_with_source_for("S-consumer") else {
            panic!("readable cached baseline");
        };
        assert_eq!(first.decode_generation, cached.decode_generation);
        assert_ne!(first.decode_generation, 0);
        conn.lock().unwrap().execute("UPDATE revisions SET revision_id='rev-next', content_hash='same-bytes-new-identity'", []).unwrap();
        let RulesRead::Rules(next) = provider.rules_read_with_source_for("S-consumer") else {
            panic!("replacement readable");
        };
        assert!(
            matches!(next.source, BookSource::Stored { revision_id, .. } if revision_id == "rev-next")
        );
        assert_ne!(first.decode_generation, next.decode_generation);
        assert!(
            matches!(first.source, BookSource::Stored { revision_id, .. } if revision_id == "rev-test-001")
        );
    }

    /// Clients hold this name across calls and send it back; its spelling
    /// must not move with the crypto crate.
    #[test]
    fn the_base_revision_name_is_pinned() {
        assert_eq!(base_revision_of(None), "");
        let book = |json: &str| BookInForce {
            revision_id: Some("rev-1".into()),
            rules_json: json.into(),
            source: RulesBookSource::Unknown,
        };
        assert_eq!(
            base_revision_of(Some(&book("not json at all"))),
            "92628a747890d02d1459c6eb45fd13cfa63bbb6d346412cff190297cf9c33d39"
        );
        // A leading zero nibble stays: the hex is fixed-width.
        assert_eq!(
            base_revision_of(Some(&book("not json 19"))),
            "0b4447295187b5a8357ab3aa6cb10dd0911a9bc45a613f7e40411b7626a3e0a4"
        );
    }

    /// Insert a single `status='active'` row into `revisions` with the
    /// given canonical rules-json blob. Mirrors what the activation
    /// coordinator would do in production but skipping the LKG /
    /// hash-chain plumbing we don't need for this test.
    fn insert_active_revision(conn: &Mutex<Connection>, rules_json: &str) {
        let g = conn.lock().unwrap();
        // `revisions` is per-principal. This provider
        // reads the baseline principal via the storage back-compat shim, so
        // seed the row under `BASELINE_PRINCIPAL`.
        g.execute(
            "INSERT INTO revisions (
                principal, revision_id, content_hash, rules_json, status, source,
                correlation_id, created_at, activated_at
             ) VALUES (?1, ?2, ?3, ?4, 'active', 'gui-rules-edit', ?5, ?6, ?6)",
            rusqlite::params![
                nrr_storage::BASELINE_PRINCIPAL,
                "rev-test-001",
                "abc",
                rules_json,
                "corr-1",
                1_700_000_000_i64
            ],
        )
        .expect("insert");
    }

    #[test]
    fn reading_a_book_with_unrecognized_rules_reports_it_once() {
        let json = serde_json::json!({
            "schema-version": 3,
            "primary": [
                {
                    "id": "r-known",
                    "enabled": true,
                    "address-match": { "kind": "exact-fqdn", "value": "provider-unknown.example" },
                    "comment": "",
                    "action": "route",
                },
                {
                    "id": "r-future",
                    "enabled": true,
                    "address-match": { "kind": "port-span", "from": 8000, "to": 8100 },
                    "comment": "",
                    "action": "route",
                },
            ],
            "secondary": [],
        })
        .to_string();
        let snap = decode_rules_snapshot(&json, "test").expect("the known rule loads");
        assert_eq!(snap.rule_book.primary.rules().len(), 1);
        // The read already took the one report this book gets.
        assert!(!crate::production_mutation_executor::first_report_of_book(
            &json
        ));
        assert!(decode_rules_snapshot(&json, "test").is_some());
    }

    /// A book that denies a program the system needs, beside an ordinary
    /// rule: the gate accepts it, the ordinary rule is enforced, the protected
    /// one stays in the book, is kept out of enforcement and is listed.
    #[test]
    fn a_protected_rule_is_accepted_withheld_and_listed() {
        use nrr_shared::rules_json::{
            AddressMatchDto, AppMatchDto, AppPatternDto, CanonicalRulesJsonV1, RuleAction, RuleDto,
            RULES_JSON_SCHEMA_VERSION,
        };
        let critical = if cfg!(windows) {
            "svchost.exe"
        } else if cfg!(target_os = "macos") {
            "configd"
        } else {
            "networkmanager"
        };
        let dto = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![
                RuleDto {
                    id: "r-site".into(),
                    enabled: true,
                    address_match: Some(AddressMatchDto::ExactFqdn {
                        value: "site.example".into(),
                    }),
                    app_match: None,
                    comment: String::new(),
                    action: RuleAction::Route,
                    origin: None,
                },
                RuleDto {
                    id: "r-deny".into(),
                    enabled: true,
                    address_match: None,
                    app_match: Some(AppMatchDto {
                        pattern: AppPatternDto::Exact {
                            value: critical.into(),
                        },
                        include_child_processes: false,
                        override_requested: false,
                    }),
                    comment: String::new(),
                    action: RuleAction::Block,
                    origin: None,
                },
            ],
            secondary: vec![],
        };
        let json = rules_json::to_canonical_string(&dto).expect("serialise");
        assert!(
            crate::activation_coordinator::rules_with_refused_values(&json, None).is_empty(),
            "the apply is accepted"
        );

        let conn = make_state_conn();
        insert_active_revision(&conn, &json);
        let provider = ProductionRulesProvider::new(conn);
        let enforced = provider.active_rules().expect("rules present");
        let ids: Vec<&str> = enforced
            .rule_book
            .primary
            .rules()
            .iter()
            .map(|r| r.id.as_str())
            // A domain rule carries its subdomain companion `<id>+sub`.
            .filter(|id| !id.ends_with("+sub"))
            .collect();
        assert_eq!(ids, ["r-site"], "the ordinary rule is enforced alone");

        let withheld = provider.withheld_rules_for(BASELINE_PRINCIPAL);
        assert_eq!(withheld.len(), 1);
        assert_eq!(withheld[0].rule_id.as_str(), "r-deny");
        let listed = crate::rule_conflicts::protected_rule_dtos(&withheld);
        assert_eq!(
            listed[0].kind,
            nrr_shared::ipc_payloads::RuleConflictKind::ProtectedTarget
        );
        assert_eq!(listed[0].reason, "critical-process");

        let stored = provider
            .stored_rules_for(BASELINE_PRINCIPAL)
            .expect("stored rules");
        assert_eq!(
            stored.rule_book.primary.rules().len(),
            2,
            "the rule stays in the user's book"
        );
    }

    #[test]
    fn returns_none_when_no_active_revision() {
        let conn = make_state_conn();
        let provider = ProductionRulesProvider::new(conn);
        assert!(provider.active_rules().is_none());
    }

    #[test]
    fn decodes_active_revision_into_rule_book() {
        use nrr_shared::rules_json::{
            AddressMatchDto, CanonicalRulesJsonV1, RuleDto, RULES_JSON_SCHEMA_VERSION,
        };
        let dto = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![RuleDto {
                id: "r-1".into(),
                enabled: true,
                address_match: Some(AddressMatchDto::ExactIpv4 {
                    address: "203.0.113.5".into(),
                }),
                app_match: None,
                comment: String::new(),
                action: nrr_shared::rules_json::RuleAction::Route,
                origin: None,
            }],
            secondary: vec![],
        };
        let json = rules_json::to_canonical_string(&dto).expect("serialise");

        let conn = make_state_conn();
        insert_active_revision(&conn, &json);

        let provider = ProductionRulesProvider::new(conn);
        let snap = provider.active_rules().expect("active rules present");
        assert_eq!(snap.rule_book.primary.rules().len(), 1);
        assert_eq!(snap.rule_book.secondary.rules().len(), 0);
    }

    /// A book stored before the service refused bad rule values still loads:
    /// the valid rules are enforced, the refused value stays as it was stored.
    #[test]
    fn a_stored_book_with_a_refused_value_still_serves_its_valid_rules() {
        use nrr_domain::canonical::CanonicalAddressMatch;
        use nrr_shared::rules_json::{
            AddressMatchDto, CanonicalRulesJsonV1, RuleDto, RULES_JSON_SCHEMA_VERSION,
        };
        let rule = |id: &str, address_match: AddressMatchDto| RuleDto {
            id: id.into(),
            enabled: true,
            address_match: Some(address_match),
            app_match: None,
            comment: String::new(),
            action: nrr_shared::rules_json::RuleAction::Route,
            origin: None,
        };
        let dto = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![
                rule(
                    "r-1",
                    AddressMatchDto::ExactFqdn {
                        value: "192.168.1.1".into(),
                    },
                ),
                rule("r-2", AddressMatchDto::Zone { name: "123".into() }),
                rule(
                    "r-3",
                    AddressMatchDto::ExactFqdn {
                        value: "example.com".into(),
                    },
                ),
                rule(
                    "r-4",
                    AddressMatchDto::ExactIpv4 {
                        address: "203.0.113.5".into(),
                    },
                ),
            ],
            secondary: vec![],
        };
        let conn = make_state_conn();
        insert_active_revision(&conn, &rules_json::to_canonical_string(&dto).expect("json"));

        let snap = ProductionRulesProvider::new(conn)
            .active_rules()
            .expect("the stored book loads");
        let held: Vec<_> = snap
            .rule_book
            .primary
            .rules()
            .iter()
            .filter_map(|r| r.address_match.clone())
            .collect();
        assert!(held.contains(&CanonicalAddressMatch::ExactFqdn("example.com".into())));
        assert!(held.contains(&CanonicalAddressMatch::ExactIp(
            std::net::Ipv4Addr::new(203, 0, 113, 5).into()
        )));
        assert!(held.contains(&CanonicalAddressMatch::Zone("123".into())));
    }

    /// A stored rule on an address that is never a destination is not
    /// applied, and the rules table lists it as not working.
    #[test]
    fn a_stored_rule_on_no_destination_is_listed_but_not_applied() {
        use crate::ipc_handlers::providers::RulesSnapshotProvider as _;
        use nrr_shared::ipc_payloads::RulesRouteFilter;
        use nrr_shared::rules_json::{
            AddressMatchDto, CanonicalRulesJsonV1, RuleDto, RULES_JSON_SCHEMA_VERSION,
        };
        let rule = |id: &str, address: &str| RuleDto {
            id: id.into(),
            enabled: true,
            address_match: Some(AddressMatchDto::ExactIpv4 {
                address: address.into(),
            }),
            app_match: None,
            comment: String::new(),
            action: nrr_shared::rules_json::RuleAction::Route,
            origin: None,
        };
        let dto = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![rule("r-1", "203.0.113.5"), rule("r-2", "255.255.255.255")],
            secondary: vec![rule("r-3", "0.0.0.0"), rule("r-4", "198.51.100.9")],
        };
        let conn = make_state_conn();
        insert_active_revision(&conn, &rules_json::to_canonical_string(&dto).expect("json"));

        let snap = ProductionRulesProvider::new(Arc::clone(&conn))
            .active_rules()
            .expect("the rest of the book loads");
        let ids = |set: &nrr_domain::canonical::CanonicalRuleSet| -> Vec<String> {
            set.rules()
                .iter()
                .map(|r| r.id.as_str().to_owned())
                .collect()
        };
        assert_eq!(ids(&snap.rule_book.primary), ["r-1"]);
        assert_eq!(ids(&snap.rule_book.secondary), ["r-4"]);

        let rows = crate::production_handlers_misc::ProductionRulesSnapshotProvider::new(conn)
            .rules_snapshot(RulesRouteFilter::All)
            .rows;
        // Kept and listed as not working, so the user sees them and decides.
        let listed: Vec<(&str, &str)> = rows
            .iter()
            .map(|r| (r.id.as_str(), r.validation_status.as_str()))
            .collect();
        assert_eq!(
            listed,
            [
                ("r-1", "valid"),
                ("r-2", "error"),
                ("r-3", "error"),
                ("r-4", "valid")
            ]
        );
    }

    /// An application row the pipeline refuses — too long, a control
    /// character, the bare `*` — is left out of what is applied the same way;
    /// the rest of the book is in force.
    #[test]
    fn a_stored_application_the_pipeline_refuses_is_not_applied() {
        use nrr_shared::rules_json::{
            AppMatchDto, AppPatternDto, CanonicalRulesJsonV1, RuleDto, RULES_JSON_SCHEMA_VERSION,
        };
        let rule = |id: &str, value: &str| RuleDto {
            id: id.into(),
            enabled: true,
            address_match: None,
            app_match: Some(AppMatchDto {
                pattern: AppPatternDto::Exact {
                    value: value.into(),
                },
                include_child_processes: false,
                override_requested: false,
            }),
            comment: String::new(),
            action: nrr_shared::rules_json::RuleAction::Route,
            origin: None,
        };
        let long = format!("{}.exe", "a".repeat(300));
        let dto = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![
                rule("r-1", "chrome.exe"),
                rule("r-2", &long),
                rule("r-3", "bell\u{7}.exe"),
            ],
            secondary: vec![rule("r-4", "*"), rule("r-5", "tab\tname.exe")],
        };
        let conn = make_state_conn();
        insert_active_revision(&conn, &rules_json::to_canonical_string(&dto).expect("json"));

        let snap = ProductionRulesProvider::new(conn)
            .active_rules()
            .expect("the rest of the book loads");
        let ids = |set: &nrr_domain::canonical::CanonicalRuleSet| -> Vec<String> {
            set.rules()
                .iter()
                .map(|r| r.id.as_str().to_owned())
                .collect()
        };
        assert_eq!(ids(&snap.rule_book.primary), ["r-1"]);
        assert_eq!(ids(&snap.rule_book.secondary), ["r-5"]);
    }

    #[test]
    fn malformed_rules_json_degrades_to_none() {
        let conn = make_state_conn();
        insert_active_revision(&conn, "{not json");
        let provider = ProductionRulesProvider::new(conn);
        assert!(provider.active_rules().is_none());
    }

    #[test]
    fn a_newer_schema_is_read_rather_than_dropped() {
        // A revision a newer build wrote survives a downgrade: its unknown
        // kinds are kept aside, the rest applies.
        let json = r#"{"schema-version":999,"primary":[],"secondary":[]}"#;
        let conn = make_state_conn();
        insert_active_revision(&conn, json);
        let provider = ProductionRulesProvider::new(conn);
        assert!(provider.active_rules().is_some());
    }

    #[test]
    fn a_book_from_a_newer_build_keeps_its_readable_rules() {
        // An origin kind, a rule field, an action and an address kind this
        // build has never heard of must not turn the book into "no rules".
        let json = serde_json::json!({
            "schema-version": 1,
            "primary": [
                {
                    "id": "r-known",
                    "enabled": true,
                    "address-match": { "kind": "exact-fqdn", "value": "newer-origin.example" },
                    "comment": "",
                    "action": "route",
                    "origin": { "kind": "imported-by-future", "source": "x" },
                    "added-by-newer-build": { "nested": [1, 2] },
                },
                {
                    "id": "r-action",
                    "enabled": true,
                    "address-match": { "kind": "exact-fqdn", "value": "future-action.example" },
                    "comment": "",
                    "action": "tarpit",
                },
                {
                    "id": "r-kind",
                    "enabled": true,
                    "address-match": { "kind": "port-span", "from": 1, "to": 2 },
                    "comment": "",
                    "action": "route",
                },
            ],
            "secondary": [],
        })
        .to_string();
        let conn = make_state_conn();
        insert_active_revision(&conn, &json);
        let provider = ProductionRulesProvider::new(conn);
        let RulesRead::Rules(snap) = provider.rules_read_for(BASELINE_PRINCIPAL) else {
            panic!("the book must stay readable");
        };
        let ids: Vec<_> = snap
            .rule_book
            .primary
            .rules()
            .iter()
            .map(|r| r.id.as_str().to_owned())
            .collect();
        assert!(ids.contains(&"r-known".to_owned()), "ids = {ids:?}");
    }

    #[test]
    fn a_damaged_book_is_unreadable_not_empty_and_the_last_book_stays_in_force() {
        let conn = make_state_conn();
        insert_active_revision(&conn, &single_rule_json("203.0.113.5"));
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));
        let before = provider.active_rules().expect("a readable book");
        assert_eq!(before.rule_book.primary.rules().len(), 1);

        conn.lock()
            .unwrap()
            .execute(
                "UPDATE revisions SET rules_json = '{not json', content_hash = 'damaged'",
                [],
            )
            .expect("damage the row");
        assert!(matches!(
            provider.rules_read_for(BASELINE_PRINCIPAL),
            RulesRead::Unreadable(_)
        ));
        let kept = provider
            .active_rules()
            .expect("enforcement keeps the last decoded book");
        assert_eq!(kept.rule_book.primary.rules().len(), 1);
    }

    /// The user is told: health says a stored book is unreadable and the last
    /// applied rules hold, without naming whose, and a good read clears it.
    #[test]
    fn an_unreadable_book_is_on_the_health_card_until_it_reads_again() {
        use crate::health::{HealthAggregator, HealthComponent};
        use crate::state::ServiceHealthSeverity;
        let policy_card = |health: &HealthAggregator| {
            health
                .snapshot()
                .components
                .into_iter()
                .find(|c| c.component == HealthComponent::Policy)
                .map(|c| (c.severity, c.message))
        };
        let conn = make_state_conn();
        insert_active_revision(&conn, &single_rule_json("203.0.113.5"));
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));
        let health = Arc::new(HealthAggregator::new());
        provider.set_health(Arc::clone(&health));
        assert!(provider.active_rules().is_some());
        assert_eq!(policy_card(&health), None);

        let set_rules = |json: &str| {
            conn.lock()
                .unwrap()
                .execute(
                    "UPDATE revisions SET rules_json = ?1, content_hash = ?2",
                    rusqlite::params![json, format!("h-{}", json.len())],
                )
                .expect("rewrite the row");
        };
        set_rules("{not json");
        assert!(provider.active_rules().is_some(), "the last book holds");
        let (severity, message) = policy_card(&health).expect("health says so");
        assert_eq!(severity, ServiceHealthSeverity::Degraded);
        assert!(
            message.starts_with(nrr_shared::ipc_payloads::RULES_BOOK_UNREADABLE),
            "{message}"
        );
        assert!(message.contains("stay in force"), "{message}");
        assert!(!message.contains(BASELINE_PRINCIPAL), "{message}");

        set_rules(&single_rule_json("203.0.113.6"));
        assert!(provider.active_rules().is_some());
        assert_eq!(policy_card(&health), None, "a good read clears it");
    }

    /// A database error is health's alone; a book that does not decode tells
    /// its owner.
    #[test]
    fn a_transient_read_error_tells_nobody_and_a_damaged_book_tells_its_owner() {
        use crate::rules_book_notice::RulesBookNotices;
        const MINE: &str = "S-1-5-21-100-2001";
        let notices = Arc::new(RulesBookNotices::new());
        let conn = make_state_conn();
        insert_active_revision_for(&conn, MINE, &single_rule_json("203.0.113.5"));
        let provider =
            ProductionRulesProvider::new(Arc::clone(&conn)).with_notices(Arc::clone(&notices));
        assert!(provider.active_rules_for(MINE).is_some());
        let run = |sql: &str| {
            conn.lock().unwrap().execute(sql, []).expect("run");
        };

        run("ALTER TABLE revisions RENAME TO revisions_away");
        assert!(matches!(
            provider.rules_read_for(MINE),
            RulesRead::Unreadable(_)
        ));
        assert!(!notices.any(), "a database error is nobody's notice");
        run("ALTER TABLE revisions_away RENAME TO revisions");

        run("UPDATE revisions SET rules_json = '{not json', content_hash = 'damaged'");
        assert!(matches!(
            provider.rules_read_for(MINE),
            RulesRead::Unreadable(_)
        ));
        assert!(notices.unreadable_for(MINE));
    }

    /// Only the user whose own book does not read is told: once while it
    /// lasts, again when it reads, and anew when it breaks again.
    #[test]
    fn only_the_user_whose_book_does_not_read_is_told() {
        use crate::ipc_handlers::event_bus::EventBus;
        use crate::rules_book_notice::RulesBookNotices;
        use nrr_shared::ipc_payloads::StatusUpdateEvent;
        const MINE: &str = "S-1-5-21-100-1001";
        const OTHER: &str = "S-1-5-21-100-1002";
        let bus = Arc::new(EventBus::new());
        let mine = bus
            .subscribe_as("mine".into(), Some(MINE.into()), None)
            .subscription_id;
        let other = bus
            .subscribe_as("other".into(), Some(OTHER.into()), None)
            .subscription_id;
        let told = |sub: &str| -> Vec<bool> {
            bus.peek_pending_for(sub, 64)
                .into_iter()
                .filter_map(|e| match e.event {
                    StatusUpdateEvent::RulesBookUnreadable { sid, unreadable } => {
                        assert_eq!(sid, MINE, "nobody else's news");
                        Some(unreadable)
                    }
                    _ => None,
                })
                .collect()
        };
        let notices = Arc::new(RulesBookNotices::new());
        notices.attach_events(Arc::clone(&bus));
        let conn = make_state_conn();
        let original = single_rule_json("203.0.113.5");
        insert_active_revision_for(&conn, MINE, &original);
        insert_active_revision_for(&conn, OTHER, &single_rule_json("203.0.113.6"));
        let provider =
            ProductionRulesProvider::new(Arc::clone(&conn)).with_notices(Arc::clone(&notices));
        assert!(provider.active_rules_for(MINE).is_some());
        assert!(provider.active_rules_for(OTHER).is_some());
        let set_mine = |json: &str, hash: &str| {
            conn.lock()
                .unwrap()
                .execute(
                    "UPDATE revisions SET rules_json = ?1, content_hash = ?2 WHERE principal = ?3",
                    rusqlite::params![json, hash, MINE],
                )
                .expect("rewrite the row");
        };

        set_mine("{not json", "damaged");
        for _ in 0..3 {
            assert!(
                provider.active_rules_for(MINE).is_some(),
                "the last book holds"
            );
        }
        assert!(provider.active_rules_for(OTHER).is_some());
        assert_eq!(told(&mine), vec![true], "said once while it lasts");
        assert!(told(&other).is_empty());
        assert!(notices.unreadable_for(MINE));
        assert!(!notices.unreadable_for(OTHER));

        // The very book decoded before: served from the kept decode, and that
        // is a good read too.
        set_mine(&original, &format!("hash-{MINE}"));
        assert!(provider.active_rules_for(MINE).is_some());
        assert_eq!(told(&mine), vec![true, false]);
        assert!(!notices.unreadable_for(MINE));

        set_mine("{not json", "damaged-again");
        assert!(provider.active_rules_for(MINE).is_some());
        set_mine(&single_rule_json("203.0.113.7"), "fixed");
        assert!(provider.active_rules_for(MINE).is_some());
        assert_eq!(told(&mine), vec![true, false, true, false]);
        assert!(told(&other).is_empty());
    }

    #[test]
    fn schema_zero_degrades_to_none() {
        let json = r#"{"schema-version":0,"primary":[],"secondary":[]}"#;
        let conn = make_state_conn();
        insert_active_revision(&conn, json);
        let provider = ProductionRulesProvider::new(conn);
        assert!(provider.active_rules().is_none());
    }

    /// The enforcement snapshot expands a bare `ExactFqdn`
    /// rule with a `SuffixDomain` sibling IFF the per-SID `include_subdomains`
    /// toggle is on. The toggle is ON by default, so a SID with no policy
    /// row expands; only an explicit `0` leaves the rule untouched.
    #[test]
    fn subdomain_coverage_expands_exact_fqdn_only_when_toggle_on() {
        use nrr_domain::canonical::CanonicalAddressMatch;
        use nrr_shared::rules_json::{
            AddressMatchDto, CanonicalRulesJsonV1, RuleDto, RULES_JSON_SCHEMA_VERSION,
        };
        let dto = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![],
            secondary: vec![RuleDto {
                id: "r-fqdn".into(),
                enabled: true,
                address_match: Some(AddressMatchDto::ExactFqdn {
                    value: "site.example".into(),
                }),
                app_match: None,
                comment: String::new(),
                action: nrr_shared::rules_json::RuleAction::Route,
                origin: None,
            }],
        };
        let json = rules_json::to_canonical_string(&dto).expect("serialise");
        let sid = "S-1-5-21-sub";
        let conn = make_state_conn();
        insert_active_revision_for(&conn, sid, &json);
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));

        let has_suffix_sibling = |snap: &crate::per_sid_orchestrator::ActiveRulesSnapshot| {
            snap.rule_book.secondary.rules().iter().any(|r| {
                matches!(
                    &r.address_match,
                    Some(CanonicalAddressMatch::SuffixDomain(d)) if d == "site.example"
                )
            })
        };

        // No policy row → the default (ON) → apex + subdomain sibling.
        let default_on = provider.active_rules_for(sid).expect("rules present");
        assert_eq!(
            default_on.rule_book.secondary.rules().len(),
            2,
            "no policy row → default ON → apex + subdomain sibling",
        );
        assert!(
            has_suffix_sibling(&default_on),
            "a SuffixDomain sibling for the domain must be present",
        );
        // A writer reads what is stored: the sibling written back would become
        // a rule the user never wrote.
        let stored = provider.stored_rules_for(sid).expect("rules present");
        assert_eq!(stored.rule_book.secondary.rules().len(), 1);
        assert!(!has_suffix_sibling(&stored));
        // ...and that read leaves the enforcement view's cache entry alone.
        assert!(has_suffix_sibling(
            &provider.active_rules_for(sid).expect("rules present")
        ));

        // Seed the per-SID toggle explicitly OFF.
        {
            let g = conn.lock().unwrap();
            g.execute(
                "INSERT INTO secondary_block_policy
                    (sid, kill_switch_protocols, include_subdomains, updated_at)
                 VALUES (?1, 127, 0, ?2)",
                rusqlite::params![sid, 1_700_000_000_i64],
            )
            .expect("seed policy");
        }
        let off = provider.active_rules_for(sid).expect("rules present");
        assert_eq!(
            off.rule_book.secondary.rules().len(),
            1,
            "explicit toggle off → no subdomain expansion",
        );

        // Flip the stored toggle back ON.
        {
            let g = conn.lock().unwrap();
            g.execute(
                "UPDATE secondary_block_policy SET include_subdomains = 1 WHERE sid = ?1",
                rusqlite::params![sid],
            )
            .expect("update policy");
        }
        let on = provider.active_rules_for(sid).expect("rules present");
        assert_eq!(
            on.rule_book.secondary.rules().len(),
            2,
            "toggle on → apex + subdomain sibling",
        );
        assert!(
            has_suffix_sibling(&on),
            "a SuffixDomain sibling for the domain must be present",
        );
    }

    /// A `?` rule is a route of its own set; a live verdict moves it to the
    /// other one for enforcement only, and a writer reads it as stored.
    #[test]
    fn a_verify_rule_follows_its_verdict_for_enforcement_and_is_untouched_for_writers() {
        use nrr_domain::canonical::{CanonicalAddressMatch, VerifyKey};
        use nrr_domain::RuleAction;
        use nrr_shared::rules_json::{
            AddressMatchDto, CanonicalRulesJsonV1, RuleDto, RULES_JSON_SCHEMA_VERSION,
        };
        use nrr_shared::RouteRole;
        let dto = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![],
            secondary: vec![RuleDto {
                id: "r-verify".into(),
                enabled: true,
                address_match: Some(AddressMatchDto::SuffixDomain {
                    suffix: "proton.example".into(),
                }),
                app_match: None,
                comment: String::new(),
                action: nrr_shared::rules_json::RuleAction::VerifyPrimary,
                origin: None,
            }],
        };
        let json = rules_json::to_canonical_string(&dto).expect("serialise");
        // Own principal: the verdict registry is process-wide.
        let sid = "S-1-5-21-provider-verify";
        let conn = make_state_conn();
        insert_active_revision_for(&conn, sid, &json);
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));

        let enforced = provider.active_rules_for(sid).expect("rules present");
        assert!(enforced.rule_book.primary.is_empty());
        assert!(!enforced.rule_book.secondary.is_empty());
        assert!(enforced
            .rule_book
            .secondary
            .rules()
            .iter()
            .all(|r| r.action == RuleAction::Route));

        // A verdict moves its proven host; the cached decode does not hide the
        // change, and the suffix rule stays in the set it is written in.
        let key = VerifyKey {
            written: RouteRole::Secondary,
            address: CanonicalAddressMatch::SuffixDomain("proton.example".into()),
        };
        let verdict = nrr_domain::canonical::VerifyMove {
            key,
            host: "mail.proton.example".into(),
        };
        crate::verify_overlay::set(sid, [verdict].into_iter().collect());
        let moved = provider.active_rules_for(sid).expect("rules present");
        assert_eq!(moved.rule_book.secondary.len(), 1);
        assert!(moved
            .rule_book
            .primary
            .rules()
            .iter()
            .any(|r| r.address_match
                == Some(CanonicalAddressMatch::ExactFqdn(
                    "mail.proton.example".into()
                ))));

        let stored = provider.stored_rules_for(sid).expect("rules present");
        assert!(stored.rule_book.primary.is_empty());
        assert_eq!(stored.rule_book.secondary.len(), 1);
        assert_eq!(
            stored.rule_book.secondary.rules()[0].action,
            RuleAction::Verify
        );

        // Dropped: back where it is written.
        crate::verify_overlay::set(sid, std::collections::HashSet::new());
        let back = provider.active_rules_for(sid).expect("rules present");
        assert!(back.rule_book.primary.is_empty());
        assert!(!back.rule_book.secondary.is_empty());
    }

    /// Insert an active revision under an arbitrary principal.
    pub(crate) fn insert_active_revision_for(
        conn: &Mutex<Connection>,
        principal: &str,
        rules_json: &str,
    ) {
        let g = conn.lock().unwrap();
        g.execute(
            "INSERT INTO revisions (
                principal, revision_id, content_hash, rules_json, status, source,
                correlation_id, created_at, activated_at
             ) VALUES (?1, ?2, ?3, ?4, 'active', 'gui-rules-edit', ?5, ?6, ?6)",
            rusqlite::params![
                principal,
                format!("rev-{principal}"),
                format!("hash-{principal}"),
                rules_json,
                "corr-1",
                1_700_000_000_i64
            ],
        )
        .expect("insert");
    }

    fn single_rule_json(addr: &str) -> String {
        use nrr_shared::rules_json::{
            AddressMatchDto, CanonicalRulesJsonV1, RuleDto, RULES_JSON_SCHEMA_VERSION,
        };
        let dto = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![RuleDto {
                id: "r-1".into(),
                enabled: true,
                address_match: Some(AddressMatchDto::ExactIpv4 {
                    address: addr.into(),
                }),
                app_match: None,
                comment: String::new(),
                action: nrr_shared::rules_json::RuleAction::Route,
                origin: None,
            }],
            secondary: vec![],
        };
        rules_json::to_canonical_string(&dto).expect("serialise")
    }

    #[test]
    fn managed_capture_refuses_an_unsigned_or_changed_book() {
        const SUBJECT: &str = "S-1-5-21-76-77-78-1002";
        let conn = make_state_conn();
        let rules = single_rule_json("192.0.2.3");
        insert_active_revision_for(&conn, SUBJECT, &rules);
        let guard = conn.lock().expect("state DB");
        let key = [65; 32];
        let config = nrr_domain::managed_policy::ManagedPolicyConfiguration::default();
        assert!(signed_book_for_configuration(&guard, SUBJECT, &config, &key).is_err());
        let id = format!("rev-{SUBJECT}");
        RevisionsRepository::with_signing_key(&guard, key.to_vec())
            .re_sign_row(&id)
            .expect("sign fixture")
            .expect("fixture exists");
        let signed =
            signed_book_for_configuration(&guard, SUBJECT, &config, &key).expect("signed book");
        assert_eq!(signed.rules_json, rules);
        assert_eq!(signed.revision_id, id);
        guard
            .execute(
                "UPDATE revisions SET rules_json = ?1 WHERE revision_id = ?2",
                rusqlite::params![single_rule_json("192.0.2.4"), id],
            )
            .expect("modify fixture");
        assert!(signed_book_for_configuration(&guard, SUBJECT, &config, &key).is_err());
    }

    #[test]
    fn managed_book_is_read_through_to_owner_without_overwriting_personal_books() {
        use nrr_domain::managed_policy::ManagedPolicyConfiguration;
        use nrr_domain::user_principal::UserPrincipal;
        use nrr_storage::managed_policy::ManagedPolicyRepository;
        const OWNER: &str = "S-1-5-21-14-15-16-1001";
        const SUBJECT: &str = "S-1-5-21-14-15-16-1002";

        let conn = make_state_conn();
        let owner_book = single_rule_json("203.0.113.5");
        let subject_book = single_rule_json("198.51.100.9");
        insert_active_revision_for(&conn, OWNER, &owner_book);
        insert_active_revision_for(&conn, SUBJECT, &subject_book);
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));
        let independent = provider
            .stored_book_for_review(SUBJECT)
            .expect("personal book");
        assert_eq!(independent.0.as_deref(), Some(subject_book.as_str()));
        assert!(
            matches!(provider.rules_read_with_source_for(SUBJECT), RulesRead::Rules(SourcedRulesSnapshot { source: BookSource::Stored { owner, .. }, .. }) if owner == SUBJECT)
        );

        {
            let guard = conn.lock().expect("DB");
            guard
                .execute(
                    "INSERT INTO secondary_block_policy
                    (sid, kill_switch_protocols, include_subdomains, updated_at)
                 VALUES (?1, 127, 0, 1)",
                    rusqlite::params![OWNER],
                )
                .expect("owner's subdomain policy");
            assert!(include_subdomains_for(&guard, SUBJECT));
            let repository = ManagedPolicyRepository::new(&guard);
            let initial = repository.get().expect("independent mode");
            let managed = ManagedPolicyConfiguration::new(
                true,
                Some(UserPrincipal::from_windows_sid(OWNER).expect("owner")),
            )
            .expect("mode");
            let proposed = book_for_configuration(&guard, SUBJECT, &managed)
                .expect("read proposed configuration")
                .expect("owner book in proposed configuration");
            assert_eq!(proposed.rules_json, owner_book);
            assert_eq!(proposed.source, RulesBookSource::Managed);
            let proposed_for_owner = book_for_configuration(&guard, OWNER, &managed)
                .expect("read proposed configuration for owner")
                .expect("managed owner book");
            assert_eq!(proposed_for_owner.source, RulesBookSource::Managed);
            assert_eq!(repository.get().expect("unmodified configuration"), initial);
            assert!(repository
                .compare_and_set(&initial, &managed, 1)
                .expect("enable"));
            assert!(!include_subdomains_for(&guard, SUBJECT));
        }
        let RulesRead::Rules(subject) = provider.rules_read_with_source_for(SUBJECT) else {
            panic!("effective owner book");
        };
        let RulesRead::Rules(owner) = provider.rules_read_with_source_for(OWNER) else {
            panic!("owner book");
        };
        assert!(matches!(&subject.source, BookSource::Stored { owner, .. } if owner == OWNER));
        assert_ne!(
            subject.decode_generation, owner.decode_generation,
            "separate subject cache entries"
        );
        let effective = provider
            .stored_book_for_review(SUBJECT)
            .expect("managed book");
        assert_eq!(effective.0.as_deref(), Some(owner_book.as_str()));
        assert_eq!(
            provider.base_revision_for(SUBJECT),
            provider.base_revision_for(OWNER)
        );
        assert_eq!(
            provider.stored_revision_for(SUBJECT),
            provider.stored_revision_for(OWNER)
        );

        {
            let guard = conn.lock().expect("DB");
            let repository = ManagedPolicyRepository::new(&guard);
            let managed = repository.get().expect("managed mode");
            assert!(repository
                .compare_and_set(&managed, &ManagedPolicyConfiguration::default(), 2)
                .expect("disable"));
        }
        assert_eq!(
            provider
                .stored_book_for_review(SUBJECT)
                .expect("restored personal book"),
            independent
        );
        assert!(
            matches!(provider.rules_read_with_source_for(SUBJECT), RulesRead::Rules(SourcedRulesSnapshot { source: BookSource::Stored { owner, .. }, .. }) if owner == SUBJECT)
        );
        conn.lock()
            .expect("DB")
            .execute_batch("DROP TABLE managed_policy_configuration")
            .expect("unreadable configuration");
        assert!(matches!(
            provider.rules_read_for(SUBJECT),
            RulesRead::Unreadable(_)
        ));
    }

    #[test]
    fn managed_book_keeps_route_verdicts_attributed_to_the_actual_subject() {
        use nrr_domain::canonical::{CanonicalAddressMatch, VerifyKey, VerifyMove};
        use nrr_domain::managed_policy::ManagedPolicyConfiguration;
        use nrr_domain::user_principal::UserPrincipal;
        use nrr_shared::rules_json::{
            AddressMatchDto, CanonicalRulesJsonV1, RuleDto, RULES_JSON_SCHEMA_VERSION,
        };
        use nrr_shared::RouteRole;
        use nrr_storage::managed_policy::ManagedPolicyRepository;
        const OWNER: &str = "S-1-5-21-99-98-97-1001";
        const SUBJECT: &str = "S-1-5-21-99-98-97-1002";
        let conn = make_state_conn();
        let dto = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![],
            secondary: vec![RuleDto {
                id: "verify".into(),
                enabled: true,
                address_match: Some(AddressMatchDto::SuffixDomain {
                    suffix: "managed.example".into(),
                }),
                app_match: None,
                comment: String::new(),
                action: nrr_shared::rules_json::RuleAction::VerifyPrimary,
                origin: None,
            }],
        };
        insert_active_revision_for(
            &conn,
            OWNER,
            &rules_json::to_canonical_string(&dto).expect("serialize"),
        );
        {
            let guard = conn.lock().expect("DB");
            let repo = ManagedPolicyRepository::new(&guard);
            let initial = repo.get().expect("independent");
            let managed = ManagedPolicyConfiguration::new(
                true,
                Some(UserPrincipal::from_windows_sid(OWNER).expect("owner")),
            )
            .expect("mode");
            assert!(repo.compare_and_set(&initial, &managed, 1).expect("enable"));
        }
        let provider = ProductionRulesProvider::new(conn);
        let owner_move = VerifyMove {
            key: VerifyKey {
                written: RouteRole::Secondary,
                address: CanonicalAddressMatch::SuffixDomain("managed.example".into()),
            },
            host: "site.managed.example".into(),
        };
        crate::verify_overlay::set(OWNER, [owner_move.clone()].into_iter().collect());
        let owner = provider.active_rules_for(OWNER).expect("effective book");
        let subject = provider.active_rules_for(SUBJECT).expect("effective book");
        crate::verify_overlay::set(OWNER, Default::default());
        assert!(!owner.rule_book.primary.is_empty());
        assert!(subject.rule_book.primary.is_empty());
        crate::verify_overlay::set(SUBJECT, [owner_move].into_iter().collect());
        let owner = provider.active_rules_for(OWNER).expect("effective book");
        let subject = provider.active_rules_for(SUBJECT).expect("effective book");
        crate::verify_overlay::set(SUBJECT, Default::default());
        assert!(owner.rule_book.primary.is_empty());
        assert!(!subject.rule_book.primary.is_empty());
    }

    #[test]
    fn managed_book_does_not_inherit_the_temporary_override_request_flag() {
        use nrr_domain::managed_policy::ManagedPolicyConfiguration;
        use nrr_domain::user_principal::UserPrincipal;
        use nrr_shared::rules_json::{
            AppMatchDto, AppPatternDto, CanonicalRulesJsonV1, RuleDto, RULES_JSON_SCHEMA_VERSION,
        };
        use nrr_storage::managed_policy::ManagedPolicyRepository;
        const OWNER: &str = "S-1-5-21-99-98-97-1019";
        let conn = make_state_conn();
        let dto = CanonicalRulesJsonV1 {
            schema_version: RULES_JSON_SCHEMA_VERSION,
            primary: vec![],
            secondary: vec![RuleDto {
                id: "old-override".into(),
                enabled: true,
                address_match: None,
                app_match: Some(AppMatchDto {
                    pattern: AppPatternDto::Exact {
                        value: "managed-synthetic-application".into(),
                    },
                    include_child_processes: false,
                    override_requested: true,
                }),
                comment: String::new(),
                action: nrr_shared::rules_json::RuleAction::Route,
                origin: None,
            }],
        };
        insert_active_revision_for(
            &conn,
            OWNER,
            &rules_json::to_canonical_string(&dto).expect("serialize"),
        );
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));
        let override_requested = |snapshot: ActiveRulesSnapshot| {
            snapshot.rule_book.secondary.rules()[0]
                .app_match
                .as_ref()
                .expect("application")
                .override_requested
        };
        assert!(override_requested(
            provider
                .active_rules_for(OWNER)
                .expect("independent enforcement")
        ));
        {
            let guard = conn.lock().expect("DB");
            let repo = ManagedPolicyRepository::new(&guard);
            let initial = repo.get().expect("independent");
            let managed = ManagedPolicyConfiguration::new(
                true,
                Some(UserPrincipal::from_windows_sid(OWNER).expect("owner")),
            )
            .expect("mode");
            assert!(repo.compare_and_set(&initial, &managed, 1).expect("enable"));
        }
        assert!(!override_requested(
            provider
                .active_rules_for(OWNER)
                .expect("managed enforcement")
        ));
        assert!(override_requested(
            provider
                .stored_rules_for(OWNER)
                .expect("preserved stored book")
        ));
        {
            let guard = conn.lock().expect("DB");
            let repo = ManagedPolicyRepository::new(&guard);
            let managed = repo.get().expect("managed");
            assert!(repo
                .compare_and_set(&managed, &ManagedPolicyConfiguration::default(), 2)
                .expect("disable"));
        }
        assert!(override_requested(
            provider
                .active_rules_for(OWNER)
                .expect("restored enforcement")
        ));
    }

    #[test]
    fn active_rules_for_reads_through_to_baseline_when_principal_has_none() {
        // a principal with no own active revision inherits
        // the baseline (lazy divergence). No rows are created for the user.
        let conn = make_state_conn();
        insert_active_revision(&conn, &single_rule_json("203.0.113.5"));
        let provider = ProductionRulesProvider::new(conn);

        let snap = provider
            .active_rules_for("S-1-5-21-NEW-USER")
            .expect("read-through to baseline");
        assert_eq!(snap.rule_book.primary.rules().len(), 1);
    }

    #[test]
    fn the_stored_revision_name_follows_the_book_a_writer_reads() {
        let conn = make_state_conn();
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));
        let user = "S-1-5-21-NAMED";
        assert_eq!(provider.stored_revision_for(user), None, "no book at all");

        insert_active_revision(&conn, &single_rule_json("203.0.113.5"));
        let inherited = provider.stored_revision_for(user).expect("baseline named");
        assert!(inherited.starts_with(nrr_storage::BASELINE_PRINCIPAL));

        insert_active_revision_for(&conn, user, &single_rule_json("198.51.100.9"));
        let own = provider.stored_revision_for(user).expect("own named");
        assert_ne!(own, inherited, "diverging is a new book");
        assert_eq!(provider.stored_revision_for(user), Some(own));
        assert_eq!(provider.decode_count(), 0, "naming decodes nothing");
    }

    /// A user reading the baseline through carries the administrator's
    /// machine-wide blocks; one with a book of their own does not.
    #[test]
    fn only_a_read_through_book_is_the_baseline() {
        let conn = make_state_conn();
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));
        let user = "S-1-5-21-OWNBOOK";
        assert!(provider.rules_are_baseline_for(nrr_storage::BASELINE_PRINCIPAL));
        insert_active_revision(&conn, &single_rule_json("203.0.113.5"));
        assert!(
            provider.rules_are_baseline_for(user),
            "reads the baseline through"
        );
        insert_active_revision_for(&conn, user, &single_rule_json("198.51.100.9"));
        assert!(
            !provider.rules_are_baseline_for(user),
            "a book of their own"
        );
    }

    #[test]
    fn active_rules_for_prefers_principals_own_revision_over_baseline() {
        // Once a user has their own active revision it wins over baseline.
        let conn = make_state_conn();
        insert_active_revision(&conn, &single_rule_json("203.0.113.5")); // baseline: 1 rule
        let user = "S-1-5-21-DIVERGED";
        // User's own revision has a different (still single-rule) book; the
        // point is it is THEIR row, not the baseline row.
        insert_active_revision_for(&conn, user, &single_rule_json("198.51.100.9"));
        let provider = ProductionRulesProvider::new(conn);

        let snap = provider.active_rules_for(user).expect("own revision");
        assert_eq!(snap.rule_book.primary.rules().len(), 1);
        // Baseline still resolves independently for a different fresh user.
        let other = provider
            .active_rules_for("S-1-5-21-OTHER")
            .expect("read-through");
        assert_eq!(other.rule_book.primary.rules().len(), 1);
    }

    /// The overlay is keyed by database path, so these need a real file.
    fn make_file_state_conn(dir: &tempfile::TempDir) -> Arc<Mutex<Connection>> {
        let conn = Connection::open(dir.path().join("state.db")).expect("open");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate");
        Arc::new(Mutex::new(runner.into_connection()))
    }

    fn names(snap: &ActiveRulesSnapshot, addr: &str) -> bool {
        format!("{:?}", snap.rule_book.primary.rules()).contains(addr)
    }

    #[test]
    fn a_revision_mid_activation_wins_over_the_stored_one_until_withdrawn() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = make_file_state_conn(&dir);
        let user = "S-1-5-21-APPLYING";
        insert_active_revision_for(&conn, user, &single_rule_json("203.0.113.5"));
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));

        let activation = crate::per_sid_orchestrator::ActivationBookIdentity {
            revision_id: nrr_domain::revision::RevisionId::from_prefixed_string(
                "rev-applying".to_owned(),
            )
            .expect("revision ID"),
            attempt_id: "attempt-applying".to_owned(),
        };
        let guard = {
            let g = conn.lock().unwrap();
            applying_revision_overlay::publish_activation(
                &g,
                user,
                &single_rule_json("198.51.100.9"),
                activation.clone(),
            )
        };
        let RulesRead::Rules(during) = provider.rules_read_with_source_for(user) else {
            panic!("applying rules unreadable");
        };
        assert!(
            names(&during.snapshot, "198.51.100.9"),
            "the applying revision is served"
        );
        assert!(matches!(
            during.source,
            BookSource::Applying { owner, activation: Some(observed), .. }
                if owner == user && observed == activation
        ));
        drop(guard);
        let after = provider.active_rules_for(user).expect("rules");
        assert!(names(&after, "203.0.113.5"), "the stored revision is back");
    }

    #[test]
    fn preview_does_not_replace_the_live_decoded_book() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = make_file_state_conn(&dir);
        let user = "S-1-5-21-PREVIEW-CACHE";
        insert_active_revision_for(&conn, user, &single_rule_json("203.0.113.5"));
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));
        let live = provider.active_rules_for(user).expect("live rules");
        assert!(names(&live, "203.0.113.5"));
        {
            let guard = conn.lock().expect("state DB");
            let preview = applying_revision_overlay::preview_on_this_thread(
                &guard,
                user,
                &single_rule_json("198.51.100.9"),
            );
            drop(guard);
            let candidate = provider.active_rules_for(user).expect("preview rules");
            assert!(names(&candidate, "198.51.100.9"));
            drop(preview);
        }
        let after = provider.active_rules_for(user).expect("live rules again");
        assert!(names(&after, "203.0.113.5"));
        assert_eq!(
            provider.decode_count(),
            1,
            "preview displaced the live decode"
        );
    }

    #[test]
    fn an_unreadable_preview_does_not_report_or_fall_back_to_the_live_book() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = make_file_state_conn(&dir);
        let user = "S-1-5-21-PREVIEW-ERROR";
        insert_active_revision_for(&conn, user, &single_rule_json("203.0.113.5"));
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));
        assert!(provider.active_rules_for(user).is_some());
        {
            let guard = conn.lock().expect("state DB");
            let preview = applying_revision_overlay::preview_on_this_thread(&guard, user, "{");
            drop(guard);
            assert!(provider.active_rules_for(user).is_none());
            drop(preview);
        }
        assert!(provider.unreadable.lock().expect("unreadable").is_empty());
        assert!(provider.active_rules_for(user).is_some());
        assert_eq!(provider.decode_count(), 1);
    }

    #[test]
    fn an_unchanged_source_is_decoded_once_and_any_change_is_seen_at_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = make_file_state_conn(&dir);
        let user = "S-1-5-21-CACHED";
        insert_active_revision_for(&conn, user, &single_rule_json("203.0.113.5"));
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));

        for _ in 0..5 {
            let snap = provider.active_rules_for(user).expect("rules");
            assert!(names(&snap, "203.0.113.5"));
        }
        assert_eq!(provider.decode_count(), 1, "unchanged revision: one decode");

        // Activation of a new revision: served on the very next read.
        {
            let g = conn.lock().unwrap();
            g.execute(
                "UPDATE revisions SET status = 'superseded' WHERE principal = ?1",
                rusqlite::params![user],
            )
            .expect("supersede");
            g.execute(
                "INSERT INTO revisions (
                    principal, revision_id, content_hash, rules_json, status, source,
                    correlation_id, created_at, activated_at
                 ) VALUES (?1, 'rev-2', 'hash-2', ?2, 'active', 'gui-rules-edit', 'c2', 2, 2)",
                rusqlite::params![user, single_rule_json("198.51.100.9")],
            )
            .expect("insert");
        }
        let next = provider.active_rules_for(user).expect("rules");
        assert!(names(&next, "198.51.100.9"), "new revision seen at once");
        provider.active_rules_for(user).expect("rules");
        assert_eq!(provider.decode_count(), 2);

        // The applying overlay and its withdrawal are both seen at once.
        let guard = {
            let g = conn.lock().unwrap();
            applying_revision_overlay::publish(&g, user, &single_rule_json("192.0.2.7"))
        };
        let during = provider.active_rules_for(user).expect("rules");
        assert!(names(&during, "192.0.2.7"));
        provider.active_rules_for(user).expect("rules");
        assert_eq!(provider.decode_count(), 3);
        drop(guard);
        let after = provider.active_rules_for(user).expect("rules");
        assert!(names(&after, "198.51.100.9"));

        // A subdomain-setting flip is a new source too.
        let before_flip = provider.decode_count();
        {
            let g = conn.lock().unwrap();
            g.execute(
                "INSERT INTO secondary_block_policy
                    (sid, kill_switch_protocols, include_subdomains, updated_at)
                 VALUES (?1, 127, 0, 1)",
                rusqlite::params![user],
            )
            .expect("seed policy");
        }
        provider.active_rules_for(user).expect("rules");
        assert_eq!(provider.decode_count(), before_flip + 1);
    }

    #[test]
    fn a_baseline_mid_activation_reaches_inheriting_users_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let conn = make_file_state_conn(&dir);
        insert_active_revision(&conn, &single_rule_json("203.0.113.5"));
        let diverged = "S-1-5-21-DIVERGED";
        insert_active_revision_for(&conn, diverged, &single_rule_json("192.0.2.7"));
        let provider = ProductionRulesProvider::new(Arc::clone(&conn));

        let _guard = {
            let g = conn.lock().unwrap();
            applying_revision_overlay::publish(
                &g,
                BASELINE_PRINCIPAL,
                &single_rule_json("198.51.100.9"),
            )
        };
        let inheriting = provider.active_rules_for("S-1-5-21-NEW").expect("rules");
        assert!(names(&inheriting, "198.51.100.9"));
        let own = provider.active_rules_for(diverged).expect("rules");
        assert!(names(&own, "192.0.2.7"));
    }
}
