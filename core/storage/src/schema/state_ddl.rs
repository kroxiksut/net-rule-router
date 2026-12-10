// ── SQL DDL — nrr_service_state.db ───────────────────────────────────────────

/// DDL for the `active_revision` singleton table.
///
/// Dead since the rollback target became DERIVED from `revisions`: nothing
/// reads or writes either singleton any more. They are still created because
/// this is the v1 DDL and the migration runner validates a stored checksum per
/// migration — editing v1 would make every existing database report a failed
/// history. Two empty tables cost nothing; a false integrity failure costs the
/// user their service.
///
/// Same applies to `last_known_good` below.
const CREATE_ACTIVE_REVISION: &str = "
CREATE TABLE IF NOT EXISTS active_revision (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    revision_id     TEXT    NOT NULL,
    activated_at    INTEGER NOT NULL,
    last_verified_at INTEGER
)";

/// DDL for the `last_known_good` singleton table.
const CREATE_LAST_KNOWN_GOOD: &str = "
CREATE TABLE IF NOT EXISTS last_known_good (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    revision_id  TEXT    NOT NULL,
    promoted_at  INTEGER NOT NULL
)";

/// DDL for the `integrity_log` table (integrity check history).
const CREATE_INTEGRITY_LOG: &str = "
CREATE TABLE IF NOT EXISTS integrity_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    result      TEXT    NOT NULL,
    detail      TEXT,
    checked_at  INTEGER NOT NULL
)";

const IDX_INTEGRITY_LOG_CHECKED: &str = "CREATE INDEX IF NOT EXISTS idx_integrity_log_checked
     ON integrity_log(checked_at)";

/// Ordered list of all DDL statements for `nrr_service_state.db` v1.
pub const STATE_DB_V1_DDL: &[&str] = &[
    CREATE_ACTIVE_REVISION,
    CREATE_LAST_KNOWN_GOOD,
    CREATE_INTEGRITY_LOG,
    IDX_INTEGRITY_LOG_CHECKED,
];

/// Schema v2: `integrity_hash` on the machine-wide pointer tables. Both tables
/// were dropped in v60; tampering is caught by `revisions.row_hmac`.
pub const STATE_DB_V2_DDL: &[&str] = &[
    "ALTER TABLE active_revision  ADD COLUMN integrity_hash TEXT",
    "ALTER TABLE last_known_good  ADD COLUMN integrity_hash TEXT",
];

/// DDL for `nrr_service_state.db` schema v3: adds the `security_alerts` table
/// for persistent tamper-visible alert state.
///
/// Alert events are stored in NDJSON files (`nrr_audit_*.ndjson`); this table
/// only records the mutable alert *state* (Active/Acknowledged/Resolved/Superseded).
/// The `raised_file` / `ack_file` / `resolved_file` columns record which NDJSON
/// file holds the corresponding audit event so the UI can retrieve the full detail.
pub const STATE_DB_V3_DDL: &[&str] = &[
    "
CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id          TEXT    PRIMARY KEY,
    kind              TEXT    NOT NULL,
    state             TEXT    NOT NULL DEFAULT 'active',
    raised_event_seq  INTEGER NOT NULL,
    raised_file       TEXT    NOT NULL,
    ack_event_seq     INTEGER,
    ack_file          TEXT,
    resolved_event_seq INTEGER,
    resolved_file     TEXT,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    reason_code       TEXT    NOT NULL
)",
    "CREATE INDEX IF NOT EXISTS idx_security_alerts_state
 ON security_alerts(state)",
    "CREATE INDEX IF NOT EXISTS idx_security_alerts_created
 ON security_alerts(created_at)",
];

/// DDL for `nrr_service_state.db` schema v4: adds the `apply_snapshots` table
/// for persisting pre-apply platform state.
///
/// Each row is keyed by `attempt_id` (from `ApplyAttemptMarker`). The JSON
/// blob holds a serialized `PlatformStateSnapshot`. Schema version is stored
/// for forward-compatibility: a snapshot with an unknown schema version is
/// rejected with `RecoveryRequired` rather than silently ignored.
///
/// Nothing writes it: the repository over it was removed unused, and the
/// table stays because dropping it needs a migration of its own.
pub const STATE_DB_V4_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS apply_snapshots (
    attempt_id      TEXT    PRIMARY KEY,
    snapshot_hash   TEXT    NOT NULL,
    snapshot_json   TEXT    NOT NULL,
    schema_version  INTEGER NOT NULL DEFAULT 1,
    created_at      INTEGER NOT NULL
)",
    "CREATE INDEX IF NOT EXISTS idx_apply_snapshots_created
 ON apply_snapshots(created_at)",
];

/// Schema v5: per-SID routing policy tables.
///
/// Each OS user (identified by `sid` as `S-1-5-21-...` string) owns an
/// independent route binding pair, behavior mode, secondary-block flag,
/// and migration ledger. The multi-user model reads these
/// per-SID rows when building per-user WFP filter sets.
///
/// `route_bindings` PK is `(sid, role)` — one primary + one secondary
/// per user maximum. `behavior_mode` and `secondary_block_policy` carry
/// SID as the sole PK (one row per user).
///
/// `migration_state` is per-SID per-`migration_id` so each user's GUI
/// migration runs independently. The first migration recorded here is
/// `legacy_preferences_v1` (cleanup of `UiPreferences` policy fields).
pub const STATE_DB_V5_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS route_bindings (
    sid              TEXT    NOT NULL,
    role             TEXT    NOT NULL CHECK(role IN ('primary','secondary')),
    stable_id        TEXT    NOT NULL,
    display_name     TEXT    NOT NULL,
    user_confirmed   INTEGER NOT NULL DEFAULT 0,
    updated_at       INTEGER NOT NULL,
    binding_source   TEXT    NOT NULL CHECK(binding_source IN
                                ('user-assigned',
                                 'migrated-from-preferences',
                                 'recovery')),
    PRIMARY KEY (sid, role)
)",
    "CREATE INDEX IF NOT EXISTS idx_route_bindings_sid
 ON route_bindings(sid)",
    "CREATE TABLE IF NOT EXISTS behavior_mode (
    sid              TEXT    PRIMARY KEY,
    mode             TEXT    NOT NULL CHECK(mode IN
                                ('prefer-primary',
                                 'prefer-secondary-when-available',
                                 'strict-secondary-fail-closed')),
    updated_at       INTEGER NOT NULL
)",
    "CREATE TABLE IF NOT EXISTS secondary_block_policy (
    sid              TEXT    PRIMARY KEY,
    block_secondary_when_unavailable INTEGER NOT NULL DEFAULT 0,
    updated_at       INTEGER NOT NULL
)",
    "CREATE TABLE IF NOT EXISTS migration_state (
    sid              TEXT    NOT NULL,
    migration_id     TEXT    NOT NULL,
    completed_at     INTEGER NOT NULL,
    detail_json      TEXT,
    PRIMARY KEY (sid, migration_id)
)",
];

/// Schema v6: rules-revision history + active pointer +
/// mutation tokens.
///
/// Per the Variant C decision, revisions version **rules only** — per-SID
/// bindings live in the v5 tables and are not revision-tracked. The
/// `rules_json` column stores a serialised
/// `nrr_domain::rules_revision::RulesRevisionContent` (format opaque to
/// storage; service-runtime owns serialisation).
///
/// Slug values match the enums in `nrr_domain::rules_revision`:
/// - `status`: `RevisionStatus` (5 variants, `'rolled-back'` includes the dash)
/// - `source`: `RulesRevisionSource`
///
/// `idx_one_active_revision` is a partial unique index — exactly one row
/// can carry `status='active'` at a time. Concurrent activations from
/// different threads serialize through this constraint plus the SQL
/// transaction the activation coordinator opens.
///
/// `active_revision_pointer` tracks which revision is currently applied (one
/// row per principal since the per-principal migration). `apply_attempt_id`
/// is never written.
///
/// `mutation_tokens` persists confirmation tokens across service restart
/// so a user with an open review dialog does not lose their token if the
/// service is restarted between issue and consume. The `consumed` flag is
/// kept until expiration for audit replay; `gc_expired` removes rows
/// older than `expires_at + 1 day`.
///
/// `risk_level` CHECK uses 3 values matching `nrr_domain::revision::RiskLevel`
/// (Low/Medium/High) — the risk scoring engine in `nrr-domain::risk` is
/// tuned to 3 levels; Critical is added later (see schema v12).
pub const STATE_DB_V6_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS revisions (
    revision_id          TEXT    PRIMARY KEY,
    content_hash         TEXT    NOT NULL,
    rules_json           TEXT    NOT NULL,
    status               TEXT    NOT NULL CHECK(status IN
                            ('candidate','active','superseded','rolled-back','rejected')),
    source               TEXT    NOT NULL CHECK(source IN
                            ('gui-rules-edit','preset-import','recovery-lkg','rollback')),
    correlation_id       TEXT    NOT NULL,
    created_at           INTEGER NOT NULL,
    activated_at         INTEGER,
    superseded_at        INTEGER,
    superseded_by        TEXT,
    rejected_reason      TEXT,
    review_summary_json  TEXT,
    risk_level           TEXT    CHECK(risk_level IN ('low','medium','high'))
)",
    "CREATE INDEX IF NOT EXISTS idx_revisions_status
 ON revisions(status)",
    "CREATE INDEX IF NOT EXISTS idx_revisions_created
 ON revisions(created_at DESC)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_revision
 ON revisions(status) WHERE status = 'active'",
    "CREATE TABLE IF NOT EXISTS active_revision_pointer (
    id                INTEGER PRIMARY KEY CHECK(id = 1),
    revision_id       TEXT    REFERENCES revisions(revision_id),
    activated_at      INTEGER NOT NULL,
    apply_attempt_id  TEXT
)",
    "CREATE TABLE IF NOT EXISTS mutation_tokens (
    token                  TEXT    PRIMARY KEY,
    mutation_payload_json  TEXT    NOT NULL,
    issued_at              INTEGER NOT NULL,
    expires_at             INTEGER NOT NULL,
    consumed               INTEGER NOT NULL DEFAULT 0
)",
    "CREATE INDEX IF NOT EXISTS idx_mutation_tokens_expires
 ON mutation_tokens(expires_at)",
];

/// Schema v7: retention / apply-failure-policy /
/// routing-pause / autostart settings tables.
///
/// Four tables, all small:
/// - `retention_settings` (singleton) — drives revision GC pruning.
///   `pin_lkg=1` means the most recent superseded revision is excluded
///   from retention sweeps regardless of count cap.
/// - `apply_failure_policy_settings` (singleton) — global
///   `ApplyFailurePolicy` for the activation coordinator. Slug
///   values match `ApplyFailurePolicy::as_slug`.
/// - `routing_pause_state` (per-SID) — persistent pause flag. Default
///   absent → not paused (single-state reads return `paused=false`).
///   Consulted by the routing-presence wiring on tray connect.
/// - `autostart_state` (singleton) — last-known `HKCU\...\Run` registry
///   state. `last_known_state` slugs:
///   `'enabled' | 'disabled' | 'overridden-externally' | 'absent'`.
///
/// CHECK constraints on numeric fields enforce the validation ranges
/// from the GUI SpinBox bounds (Backend SSoT — GUI mirrors these
/// limits in QML). Insertion of out-of-range values from buggy clients
/// fails with `SqliteFailure(ConstraintViolation)`.
pub const STATE_DB_V7_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS retention_settings (
    id                    INTEGER PRIMARY KEY CHECK(id = 1),
    superseded_days       INTEGER NOT NULL DEFAULT 30
                                     CHECK(superseded_days BETWEEN 7 AND 365),
    superseded_count_cap  INTEGER NOT NULL DEFAULT 100
                                     CHECK(superseded_count_cap BETWEEN 20 AND 1000),
    rejected_days         INTEGER NOT NULL DEFAULT 7
                                     CHECK(rejected_days BETWEEN 1 AND 90),
    rolledback_days       INTEGER NOT NULL DEFAULT 14
                                     CHECK(rolledback_days BETWEEN 1 AND 90),
    rolledback_count_cap  INTEGER NOT NULL DEFAULT 20
                                     CHECK(rolledback_count_cap BETWEEN 5 AND 100),
    pin_lkg               INTEGER NOT NULL DEFAULT 1 CHECK(pin_lkg IN (0, 1)),
    last_cleanup_at       INTEGER,
    updated_at            INTEGER NOT NULL
)",
    "CREATE TABLE IF NOT EXISTS apply_failure_policy_settings (
    id          INTEGER PRIMARY KEY CHECK(id = 1),
    policy      TEXT    NOT NULL CHECK(policy IN
                            ('all-or-nothing',
                             'best-effort',
                             'pre-flight-then-all-or-nothing')),
    set_by_sid  TEXT,
    set_at      INTEGER NOT NULL
)",
    "CREATE TABLE IF NOT EXISTS routing_pause_state (
    sid           TEXT    PRIMARY KEY,
    paused        INTEGER NOT NULL CHECK(paused IN (0, 1)),
    paused_at     INTEGER,
    pause_reason  TEXT,
    updated_at    INTEGER NOT NULL
)",
    "CREATE INDEX IF NOT EXISTS idx_routing_pause_paused
 ON routing_pause_state(paused) WHERE paused = 1",
    "CREATE TABLE IF NOT EXISTS autostart_state (
    id                INTEGER PRIMARY KEY CHECK(id = 1),
    enabled           INTEGER NOT NULL DEFAULT 0 CHECK(enabled IN (0, 1)),
    last_known_state  TEXT CHECK(last_known_state IS NULL OR last_known_state IN
                            ('enabled','disabled','overridden-externally','absent')),
    updated_at        INTEGER NOT NULL
)",
];

/// State DB v8. Adds the
/// `service_stability_config` singleton row mirroring
/// `nrr_service_runtime::service_stability::ServiceStabilityConfig`.
///
/// The IPC accept-failure policy is encoded as a discriminator column
/// (`ipc_accept_kind`) plus three nullable parameter columns that are
/// only meaningful when the kind is `recoverable`. A cross-field
/// CHECK constraint enforces consistency: `recoverable` requires all
/// three params to be non-NULL; `critical` requires all three to be
/// NULL. This keeps the table normalised without splitting it into
/// two — at the cost of a slightly hairy CHECK, which is still much
/// simpler than a parallel `service_stability_recoverable_params`
/// child table for one optional row.
///
/// Range CHECKs mirror the documented GUI SpinBox bounds:
///   * `ipc_max_restarts`    ∈ [1, 100], default 20
///   * `ipc_backoff_base_ms` ∈ [50, 5000], default 100
///   * `ipc_backoff_cap_ms`  ∈ [1000, 60000], default 5000
///
/// `set_by_sid` records which user wrote the row most recently (the
/// service-global setter requires admin elevation — see
/// `IpcOperationName::ServiceStabilityConfigSet`).
pub const STATE_DB_V8_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS service_stability_config (
    id                   INTEGER PRIMARY KEY CHECK(id = 1),
    ipc_accept_kind      TEXT    NOT NULL CHECK(ipc_accept_kind IN
                              ('recoverable', 'critical')),
    ipc_max_restarts     INTEGER CHECK(ipc_max_restarts IS NULL
                              OR ipc_max_restarts BETWEEN 1 AND 100),
    ipc_backoff_base_ms  INTEGER CHECK(ipc_backoff_base_ms IS NULL
                              OR ipc_backoff_base_ms BETWEEN 50 AND 5000),
    ipc_backoff_cap_ms   INTEGER CHECK(ipc_backoff_cap_ms IS NULL
                              OR ipc_backoff_cap_ms BETWEEN 1000 AND 60000),
    set_by_sid           TEXT,
    updated_at           INTEGER NOT NULL,
    CHECK (
        (ipc_accept_kind = 'recoverable'
            AND ipc_max_restarts    IS NOT NULL
            AND ipc_backoff_base_ms IS NOT NULL
            AND ipc_backoff_cap_ms  IS NOT NULL)
        OR
        (ipc_accept_kind = 'critical'
            AND ipc_max_restarts    IS NULL
            AND ipc_backoff_base_ms IS NULL
            AND ipc_backoff_cap_ms  IS NULL)
    )
)"];

/// State DB v9. Adds the `verbose_logging` column to
/// `service_stability_config` so the GUI toggle can persist alongside
/// the existing policy fields. Default `0` (= disabled): only
/// `tracing::info!`/`warn!`/`error!` events reach the operational
/// NDJSON. When set to `1`, the service installs
/// `tracing_subscriber::EnvFilter::new("nrr=debug,info")` instead of
/// the canonical default, surfacing `tracing::debug!` events from the
/// IPC and mutation paths.
///
/// `ALTER TABLE ADD COLUMN` is the simplest forward migration — SQLite
/// supports it without rewriting the row data, and the column-level
/// CHECK is enough (no cross-field constraint involved). Existing
/// rows backfill with the column default (0).
pub const STATE_DB_V9_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN verbose_logging INTEGER NOT NULL DEFAULT 0 \
CHECK(verbose_logging IN (0, 1))"];

/// State DB v10. Persistent store for the
/// per-`DecisionId` explain snapshot. Without this, every
/// `DiagnosticsFacade::get_explain` call falls through to
/// `Unavailable::DecisionNotFound` and the GUI probe widget renders
/// "explain unavailable" even for decisions the service made seconds
/// ago.
///
/// Row shape:
/// - `decision_id`     — UUID v4 string, PRIMARY KEY. One row per
///   produced `DecisionOutcome`.
/// - `created_at`      — UTC ms the snapshot was written. Sorted-by
///   index uses this for retention sweeps.
/// - `redaction_level` — slug of the redaction mode applied at write
///   time (`compact-ui` / `diagnostics` / `developer-trace`).
/// - `payload_json`    — serialised `ExplainResponse` snapshot. The
///   service rehydrates this on `get_explain`; the GUI never sees the
///   raw JSON, only the projected compact view.
/// - `expires_at`      — UTC ms after which the retention sweep drops
///   the row. Default TTL today is 7 days; the column lets future
///   admin tooling set per-row TTL without a schema bump.
///
/// `idx_explain_expires_created` accelerates the retention sweep
/// (`WHERE expires_at <= ? ORDER BY created_at`); the primary key
/// already covers per-decision-id lookups.
pub const STATE_DB_V10_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS explain_snapshots (
    decision_id      TEXT    NOT NULL PRIMARY KEY,
    created_at       INTEGER NOT NULL,
    redaction_level  TEXT    NOT NULL CHECK(redaction_level IN
                          ('compact-ui', 'diagnostics', 'developer-trace')),
    payload_json     TEXT    NOT NULL,
    expires_at       INTEGER NOT NULL
)",
    "CREATE INDEX IF NOT EXISTS idx_explain_expires_created
    ON explain_snapshots (expires_at, created_at)",
];

/// State DB v11. Adds the `row_hmac` column to
/// `revisions` so the service can detect external tampering of the
/// state DB (admin or rogue process directly editing SQLite outside
/// the service's own write paths).
///
/// **Lazy backfill.** Pre-existing rows survive the migration with
/// `row_hmac = x''` (empty blob — the DEFAULT). The
/// `RevisionsRepository` read path treats empty HMAC as "unsigned"
/// (NOT "tampered"). On the next successful mutation the new row's
/// HMAC is populated; older rows stay unsigned until a re-sign
/// flow walks the table.
///
/// **No one-shot backfill in the migration.** The HMAC key lives
/// in DPAPI-protected storage that the service-runtime opens AFTER
/// the storage layer; threading a key into the migration would
/// muddy the crate boundary (nrr-storage is platform-agnostic).
/// Lazy backfill keeps the migration pure SQL.
pub const STATE_DB_V11_DDL: &[&str] =
    &["ALTER TABLE revisions ADD COLUMN row_hmac BLOB NOT NULL DEFAULT x''"];

/// Reserved sentinel `principal` value for the admin-managed **baseline**
/// rule book. Stored in the `principal` column of
/// `revisions` / `active_revision_pointer` / `mutation_tokens` exactly like
/// a real OS-user principal, but reserved so it can never collide with a
/// Windows SID (which always begins with `S-`). Per-user revisions are
/// seeded from the baseline on first use; legacy global rules map onto
/// this sentinel via the storage back-compat shims.
///
/// The SSOT for this constant (plus the typed
/// [`nrr_domain::user_principal::UserPrincipal`] view and the reserved
/// cross-OS principal formats) lives in `nrr-domain`; re-exported here
/// so the existing `nrr_storage::BASELINE_PRINCIPAL` call sites are
/// unchanged.
pub use nrr_domain::user_principal::BASELINE_PRINCIPAL;

/// State DB v12. Per-principal (per-OS-user) rules
/// revisions. **Reset-style migration** (pre-release, no production data):
/// the three rules-revision tables are DROPped and recreated with a
/// `principal` partition column rather than performing a data-preserving
/// v11→v12 transform. Dev databases are wiped of revision history; the
/// per-SID routing tables from v5 (`route_bindings` etc.) are untouched.
///
/// Shape changes vs v6/v11:
/// - `revisions` gains `principal TEXT NOT NULL`; PRIMARY KEY becomes
///   `(principal, revision_id)`. `revision_id` stays a globally-unique
///   UUID, so it remains addressable on its own, but the composite key
///   lets two principals each hold their own independent history.
/// - The single-active partial unique index becomes **per-principal**:
///   `idx_one_active_revision_per_principal ON revisions(principal)
///   WHERE status='active'` — at most one active revision *per user*.
/// - `active_revision_pointer` is no longer a singleton. It is keyed by
///   `principal` (PRIMARY KEY) with a composite foreign key
///   `(principal, revision_id) → revisions(principal, revision_id)`.
/// - `mutation_tokens` gains `principal TEXT NOT NULL` so a confirmation
///   token issued for one user cannot be consumed against another's
///   revisions (authorization scoping).
/// - The `risk_level` CHECK now admits `'critical'` (`RiskLevel` gained
///   the slug, but the v6 CHECK predated it — the reset corrects the
///   latent constraint mismatch).
///
/// `row_hmac` (v11) is preserved on the recreated `revisions` table; the
/// HMAC input now includes `principal` (see `revision_hmac::RowFields`).
pub const STATE_DB_V12_DDL: &[&str] = &[
    "DROP TABLE IF EXISTS active_revision_pointer",
    "DROP TABLE IF EXISTS revisions",
    "DROP TABLE IF EXISTS mutation_tokens",
    "CREATE TABLE revisions (
    principal            TEXT    NOT NULL,
    revision_id          TEXT    NOT NULL,
    content_hash         TEXT    NOT NULL,
    rules_json           TEXT    NOT NULL,
    status               TEXT    NOT NULL CHECK(status IN
                            ('candidate','active','superseded','rolled-back','rejected')),
    source               TEXT    NOT NULL CHECK(source IN
                            ('gui-rules-edit','preset-import','recovery-lkg','rollback')),
    correlation_id       TEXT    NOT NULL,
    created_at           INTEGER NOT NULL,
    activated_at         INTEGER,
    superseded_at        INTEGER,
    superseded_by        TEXT,
    rejected_reason      TEXT,
    review_summary_json  TEXT,
    risk_level           TEXT    CHECK(risk_level IN ('low','medium','high','critical')),
    row_hmac             BLOB    NOT NULL DEFAULT x'',
    PRIMARY KEY (principal, revision_id)
)",
    "CREATE INDEX IF NOT EXISTS idx_revisions_status
 ON revisions(status)",
    "CREATE INDEX IF NOT EXISTS idx_revisions_created
 ON revisions(created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_revisions_principal
 ON revisions(principal)",
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_one_active_revision_per_principal
 ON revisions(principal) WHERE status = 'active'",
    "CREATE TABLE active_revision_pointer (
    principal         TEXT    PRIMARY KEY,
    revision_id       TEXT    NOT NULL,
    activated_at      INTEGER NOT NULL,
    apply_attempt_id  TEXT,
    FOREIGN KEY (principal, revision_id)
        REFERENCES revisions(principal, revision_id)
)",
    "CREATE TABLE mutation_tokens (
    token                  TEXT    PRIMARY KEY,
    principal              TEXT    NOT NULL,
    mutation_payload_json  TEXT    NOT NULL,
    issued_at              INTEGER NOT NULL,
    expires_at             INTEGER NOT NULL,
    consumed               INTEGER NOT NULL DEFAULT 0
)",
    "CREATE INDEX IF NOT EXISTS idx_mutation_tokens_expires
 ON mutation_tokens(expires_at)",
];

/// State DB v13. Adds two diagnostics toggles
/// to `service_stability_config`, siblings of `verbose_logging` (v9): whether
/// the opt-in connection-egress trace writes to the operational NDJSON and/or
/// streams to the GUI «Диагностика» panel. Both default `0` (off) — the trace
/// is privacy-sensitive (per-connection process + remote IP), so it never runs
/// unless an administrator turns it on. Same `ALTER TABLE ADD COLUMN` form as
/// v9; existing rows backfill with the column default.
pub const STATE_DB_V13_DDL: &[&str] = &[
    "ALTER TABLE service_stability_config \
ADD COLUMN conn_trace_ndjson INTEGER NOT NULL DEFAULT 0 \
CHECK(conn_trace_ndjson IN (0, 1))",
    "ALTER TABLE service_stability_config \
ADD COLUMN conn_trace_gui INTEGER NOT NULL DEFAULT 0 \
CHECK(conn_trace_gui IN (0, 1))",
];

/// State DB v14. Adds the `rule_scope_service_driven`
/// flag to `service_stability_config`: when `1` (the default) the service
/// enforces the active console user's routing policy continuously — even with
/// no GUI/tray connected, from boot — until the service stops; when `0` the
/// route table is only enforced while a tray is connected (cleared on
/// disconnect). Default `1` (service-driven) so a managed/locked-down install
/// (admin deploys on a non-admin user's machine) routes from boot without the
/// user ever opening the app. Same `ALTER TABLE ADD COLUMN` form as v9/v13;
/// existing rows backfill with the column default.
pub const STATE_DB_V14_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN rule_scope_service_driven INTEGER NOT NULL DEFAULT 1 \
CHECK(rule_scope_service_driven IN (0, 1))"];

/// Fail-closed vs fail-open leak protection; folded into `leak_protection` by v80.
pub const STATE_DB_V15_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN kill_switch_fail_closed INTEGER NOT NULL DEFAULT 1 \
CHECK(kill_switch_fail_closed IN (0, 1))"];

/// State DB v16. Adds the
/// `kill_switch_protocols` bitmask to `secondary_block_policy`: which IP
/// protocols the emergency block cuts. Bit layout (LSB→MSB): TCP=1, UDP=2,
/// ICMP=4, IGMP=8, GRE=16, ESP=32, Other=64 (all = 127). Default `127` —
/// block every protocol, a true kill-switch incl. ICMP/ping (which the ALE
/// connect layer can't see; those need the OUTBOUND_IPPACKET layer). Same
/// `ALTER TABLE ADD COLUMN` form as v9/v13/v14/v15; existing rows backfill
/// with the column default (all protocols).
pub const STATE_DB_V16_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN kill_switch_protocols INTEGER NOT NULL DEFAULT 127 \
CHECK(kill_switch_protocols BETWEEN 0 AND 127)"];

/// State DB v17 — persist-on-stop routing policy. Adds the
/// `routing_stop_policy` slug to `service_stability_config`, a sibling of the
/// v14 `rule_scope_service_driven` flag it lives beside: what happens to
/// NRR routing when the Windows service stops. `'teardown'` (the default)
/// removes the NRR `/32` routes and strips every WFP filter so the box
/// returns to its pre-NRR channel (secondary if still up, else direct); `'persist'`
/// keeps the `/32` routes (matched hosts keep egressing the secondary) but
/// STILL strips every block/fail-closed/kill-switch filter — a block with no
/// service to lift it is a lockout, so it is never persisted. Stored as a TEXT
/// slug (mirrors `autostart_state` / `ipc_accept_kind`) with a CHECK; existing
/// rows backfill to `'teardown'`. Same `ALTER TABLE ADD COLUMN` form as
/// v9/v13/v14/v15/v16.
pub const STATE_DB_V17_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN routing_stop_policy TEXT NOT NULL DEFAULT 'teardown' \
CHECK(routing_stop_policy IN ('teardown', 'persist'))"];

/// `log_retention_config` singleton: user-configurable
/// retention for the OPERATIONAL NDJSON logs and the AUDIT NDJSON trail (age +
/// total-size caps). Drives the service-side cleanup tasks (`CleanupJob::run_
/// logs` / `run_audit`). Defaults mirror CLAUDE.md (logs 90d/50MiB, audit
/// 365d/50MiB). CHECK ranges are deliberately wide so a GUI value (value × unit)
/// is never client-valid-but-storage-rejected; `0` size = age-only (no size
/// cap). Same singleton `id=1` pattern as `retention_settings`.
pub const STATE_DB_V18_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS log_retention_config (
    id                    INTEGER PRIMARY KEY CHECK(id = 1),
    log_max_age_days      INTEGER NOT NULL DEFAULT 90
                                     CHECK(log_max_age_days BETWEEN 1 AND 3650),
    log_max_size_bytes    INTEGER NOT NULL DEFAULT 52428800
                                     CHECK(log_max_size_bytes BETWEEN 0 AND 1099511627776),
    audit_max_age_days    INTEGER NOT NULL DEFAULT 365
                                     CHECK(audit_max_age_days BETWEEN 1 AND 3650),
    audit_max_size_bytes  INTEGER NOT NULL DEFAULT 52428800
                                     CHECK(audit_max_size_bytes BETWEEN 0 AND 1099511627776),
    updated_at            INTEGER NOT NULL
)"];

/// User-configurable FQDN cache refresh interval on
/// `service_stability_config` (sibling of the v9/v13/v14/v17 flags). Drives the
/// refresh cadence FLOOR (`FreshnessThresholds::fallback_ttl_secs`): a routed
/// site's IPs are re-resolved at most this often. CHECK 60..86400 mirrors the
/// `nrr_domain::decision_lookup::CACHE_REFRESH_{MIN,MAX}_SECS` SSOT so a value
/// can never be client-valid-but-storage-rejected; existing rows backfill to
/// the 5-minute default. Same `ALTER TABLE ADD COLUMN` form as v9/v14/v17.
pub const STATE_DB_V19_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN cache_refresh_interval_secs INTEGER NOT NULL DEFAULT 300 \
CHECK(cache_refresh_interval_secs BETWEEN 60 AND 86400)"];

/// Opt-in "treat a domain as `domain` + `*.domain`" on
/// `secondary_block_policy` (sibling of the v15/v16 kill-switch flags). When
/// `1`, the enforcement layer expands every bare-domain (`ExactFqdn`) rule with
/// a `SuffixDomain` sibling so a rule for `example.com` also covers its
/// subdomains (apex kept). Applied only to the enforcement rule book, never to
/// the canonical/stored hash. Same `ALTER TABLE ADD COLUMN` form as v15/v16.
///
/// The SQL `DEFAULT 0` below is INERT and must stay as written — the DDL string
/// is checksummed by the migration runner, and every upsert binds this column
/// explicitly. The effective product default lives in the application layer
/// (`RoutePolicyRecord::empty` and the missing-row branch of `load_block_policy`)
/// and is ON by default.
pub const STATE_DB_V20_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN include_subdomains INTEGER NOT NULL DEFAULT 0 \
CHECK(include_subdomains IN (0, 1))"];

/// `shared_ip_policy` on `secondary_block_policy`: how a
/// SHARED secondary IP (an address a secondary rule routes but that other
/// hostnames also resolve to) is treated. `0` = majority-of-ip (default,
/// balanced), `1` = majority-of-rules (conservative), `2` = any-rule-domain
/// (aggressive, historic behaviour). Codes mirror
/// `nrr_domain::shared_ip::SharedIpPolicy::as_code` so a value can never be
/// domain-valid-but-storage-rejected; existing rows backfill to `0`. Same
/// `ALTER TABLE ADD COLUMN` form as v15/v16/v20.
pub const STATE_DB_V21_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN shared_ip_policy INTEGER NOT NULL DEFAULT 0 \
CHECK(shared_ip_policy IN (0, 1, 2))"];

/// `known_stable_ids` on `route_bindings`: a newline-
/// delimited set of every stable adapter id this `(sid, role)` binding has been
/// matched to (the current `stable_id` plus historical GUIDs the auto-heal
/// folded in). The route coordinator matches a live adapter against ANY of
/// these, so a secondary adapter whose GUID rotated across a reinstall/version
/// bump is still recognised without waiting for a friendly-name heal. Seeded to the binding's
/// own `stable_id` on user assignment; the auto-heal unions each newly-matched
/// id. Newline is a safe separator — adapter ids never contain one. Existing
/// rows backfill to `''` (empty set). Same `ALTER TABLE ADD COLUMN` form as
/// v15/v16/v20/v21.
pub const STATE_DB_V22_DDL: &[&str] =
    &["ALTER TABLE route_bindings ADD COLUMN known_stable_ids TEXT NOT NULL DEFAULT ''"];

/// Block everything while the tunnel is down; folded into `leak_protection` by v80.
pub const STATE_DB_V23_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN kill_switch_block_all INTEGER NOT NULL DEFAULT 0 \
CHECK(kill_switch_block_all IN (0, 1))"];

/// `enforcement_mode` on `service_stability_config`:
/// selects the machine-wide traffic-enforcement MECHANISM. `0` = Reactive (the
/// existing reactive kill-switch — passive ETW/seeder learning, the default),
/// `1` = Resolver (a local DNS resolver that installs enforcement before it
/// answers). Global service setting (NOT per-SID), so it lives on the singleton
/// `service_stability_config` row. Codes mirror
/// `nrr_domain::enforcement_mode::EnforcementMode::as_code` so a value can never
/// be domain-valid-but-storage-rejected; existing rows backfill to `0`
/// (Reactive). Same `ALTER TABLE ADD COLUMN` form as v17/v19.
pub const STATE_DB_V24_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN enforcement_mode INTEGER NOT NULL DEFAULT 0 \
CHECK(enforcement_mode IN (0, 1))"];

/// `secondary_liveness_window_secs` on
/// `service_stability_config`: the active-ICMP-probe liveness window (SECONDS)
/// after which the kill-switch fail-closes when the secondary tunnel next-hop is
/// continuously unreachable. `0` (the default) DISABLES the probe (it never
/// fail-closes — the safe default); a non-zero value is clamped to `5..=3600` by
/// the repository on both read and write. Global service setting (NOT per-SID),
/// so it lives on the singleton `service_stability_config` row. The CHECK admits
/// `0` (disabled) plus the whole `0..=3600` range; existing rows backfill to `0`.
/// Same `ALTER TABLE ADD COLUMN` form as v19/v24.
pub const STATE_DB_V25_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN secondary_liveness_window_secs INTEGER NOT NULL DEFAULT 0 \
CHECK(secondary_liveness_window_secs BETWEEN 0 AND 3600)"];

/// The leak-protection master switch; folded into `leak_protection` by v80.
pub const STATE_DB_V26_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN kill_switch_enabled INTEGER NOT NULL DEFAULT 0 \
CHECK(kill_switch_enabled IN (0, 1))"];

/// `allow_dns_over_primary` on `secondary_block_policy`: keep name resolution
/// over the primary link (a port-scoped DNS permit) while everything else is
/// blocked. The SQL default is inert; the application default is ON.
pub const STATE_DB_V27_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN allow_dns_over_primary INTEGER NOT NULL DEFAULT 0 \
CHECK(allow_dns_over_primary IN (0, 1))"];

/// Two per-SID fields on `secondary_block_policy`: `mode_a_coverage_strategy`
/// (0 per address, 1 every unresolved destination, 2 zone widening; folded
/// into `leak_protection` by v80) and `resolve_hosts_bypass` (`1`, the default:
/// rule hosts resolve past the OS hosts/adblock file, so a routed host gets a
/// routable address instead of a `127.0.0.1` pin).
pub const STATE_DB_V28_DDL: &[&str] = &[
    "ALTER TABLE secondary_block_policy \
ADD COLUMN mode_a_coverage_strategy INTEGER NOT NULL DEFAULT 0 \
CHECK(mode_a_coverage_strategy IN (0, 1, 2))",
    "ALTER TABLE secondary_block_policy \
ADD COLUMN resolve_hosts_bypass INTEGER NOT NULL DEFAULT 1 \
CHECK(resolve_hosts_bypass IN (0, 1))",
];

/// Two persistence tables that break the
/// VPN-under-kill-switch chicken-and-egg by surviving a service restart.
///
/// `app_pattern_resolutions` — last-good exe-path resolutions keyed by the app
/// pattern (name/glob). Modelled on `hostname_ip_resolutions` in the cache DB but
/// lives in the STATE DB because an exe path is machine-wide (NOT per-SID) and
/// must not be wiped by the rebuildable-cache reset. A VPN client that is not
/// currently running and not found by the bounded Program-Files walk otherwise
/// resolves to nothing, so its ALE_APP_ID exemption never installs; persisting the
/// last-good path lets the `PersistentAppPathResolver` decorator fall back to it.
///
/// `vpn_bootstrap_endpoints` — observed (Phase 1) and, later, manually-entered
/// (Phase 2, schema headroom) VPN bootstrap server endpoints. The catch-all
/// kill-switch refuses to arm without at least one server exemption (arming a
/// block-everything with no server hole would trap the tunnel's own reconnection);
/// the live set is derived only from route observation and is lost on restart.
/// Persisting it lets exemptions survive a restart even before the VPN reconnects.
/// Phase 1 writes only `source='observed'` rows carrying `ip`; `port`, `protocol`
/// and `source='manual'` are reserved for Phase 2 corp-VPN endpoint entry.
///
/// DEV schema (v29) — throwaway, wiped freely pre-release. Purely
/// additive `CREATE TABLE`s.
pub const STATE_DB_V29_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS app_pattern_resolutions (
    pattern       TEXT    NOT NULL,
    resolved_path TEXT    NOT NULL,
    resolved_at   INTEGER NOT NULL,
    PRIMARY KEY (pattern, resolved_path)
)",
    "CREATE TABLE IF NOT EXISTS vpn_bootstrap_endpoints (
    ip         TEXT    NOT NULL,
    port       INTEGER,
    protocol   TEXT,
    source     TEXT    NOT NULL CHECK(source IN ('observed', 'manual')),
    learned_at INTEGER NOT NULL,
    PRIMARY KEY (ip, source)
)",
];

/// `route_link_provider_apps` — the **link-provider
/// applications** of a route binding: executables the user confirmed as
/// establishing/maintaining that link (a VPN client is the common case for the
/// secondary role; a plain Wi-Fi/Ethernet secondary has none). Policy-affecting
/// per-SID data — this is the service-side SSOT the VPN onboarding dialog
/// writes to. The `confirmed_vpn_exe_paths` UI preference holds the same picks
/// device-side and reseeds this table when it comes back empty, so it is a
/// recovery copy rather than a display mirror. Consumed by:
/// - kill-switch codegen — each path earns an `ALE_APP_ID` permit in the
///   `APP_EXEMPT_BASE` band so the provider app can (re)establish its link
///   under any kill-switch posture (the C4 self-blocking class);
/// - the connection-observation endpoint learner — configured basenames
///   extend the built-in `DEFAULT_VPN_EXEMPT_PATTERNS` name globs.
///
/// Keyed `(sid, role, exe_path)`: per-binding by construction, so a
/// multi-adapter model extends it without a reshape (`role` grows beyond
/// 'primary'/'secondary' with the binding model). `source` distinguishes a
/// user-confirmed pick from an auto-discovery suggestion (reserved).
///
/// DEV schema (v30) — throwaway, wiped freely pre-release. Purely
/// additive `CREATE TABLE`.
pub const STATE_DB_V30_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS route_link_provider_apps (
    sid          TEXT    NOT NULL,
    role         TEXT    NOT NULL CHECK(role IN ('primary', 'secondary')),
    exe_path     TEXT    NOT NULL,
    display_name TEXT    NOT NULL DEFAULT '',
    source       TEXT    NOT NULL DEFAULT 'user-confirmed'
                 CHECK(source IN ('user-confirmed', 'discovered')),
    updated_at   INTEGER NOT NULL,
    PRIMARY KEY (sid, role, exe_path)
)"];

/// The DoH/DoT lockdown state. Two ALTERs add the
/// per-SID toggle + scope to `secondary_block_policy` (same `ALTER ADD COLUMN`
/// form as v28); a CREATE adds the shared baseline resolver list. `doh_lockdown_
/// enabled` defaults `0` (OFF — the lockdown is an explicit opt-in; DoH browsing
/// is not broken out of the box). `doh_lockdown_scope` defaults `0` =
/// leak-protection-only (`nrr_storage::doh_lockdown::DohLockdownScope::as_code`).
/// `doh_resolver_entries` is machine-wide (no `sid`): the resolver set is a
/// shared fact, seeded with public resolvers and edited once (with elevation).
/// DEV schema (v31) — throwaway, wiped freely pre-release.
pub const STATE_DB_V31_DDL: &[&str] = &[
    "ALTER TABLE secondary_block_policy \
ADD COLUMN doh_lockdown_enabled INTEGER NOT NULL DEFAULT 0 \
CHECK(doh_lockdown_enabled IN (0, 1))",
    "ALTER TABLE secondary_block_policy \
ADD COLUMN doh_lockdown_scope INTEGER NOT NULL DEFAULT 0 \
CHECK(doh_lockdown_scope IN (0, 1))",
    "CREATE TABLE IF NOT EXISTS doh_resolver_entries (
    target_kind TEXT    NOT NULL CHECK(target_kind IN ('ip', 'host')),
    target      TEXT    NOT NULL,
    comment     TEXT    NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    updated_at  INTEGER NOT NULL,
    PRIMARY KEY (target_kind, target)
)",
];

/// Opt-in AUTOMATIC browser-history seed. One ALTER
/// adds the per-SID toggle to `secondary_block_policy` (same `ALTER ADD
/// COLUMN` form as v28/v31). Defaults `0` (OFF): browser history is
/// privacy-sensitive, so the periodic/boot seed is an explicit opt-in; the
/// manual "seed from browser history" button keeps working regardless.
///
/// DEV schema (v32) — throwaway, wiped freely pre-release. Purely
/// additive `ALTER TABLE`.
pub const STATE_DB_V32_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN browser_history_auto_seed INTEGER NOT NULL DEFAULT 0 \
CHECK(browser_history_auto_seed IN (0, 1))"];

/// Kill-switch shared-IP strictness. `0` (default,
/// "smart"): an IP the shared-IP census has seen on a direct (non-rule) host is
/// EXCLUDED from the kill-switch per-IP pin/block set, so blocking a
/// secondary-routed CDN address cannot cut an innocent co-tenant site
/// (e.g. ai-site/video-site sharing CDN front-end IPs with www.search.example).
/// `1` ("strict"): pin/block every secondary-destined IP regardless of
/// sharing; no leak, accepts the collateral.
///
/// DEV schema (v33) — throwaway, wiped freely pre-release. Purely
/// additive `ALTER TABLE`.
pub const STATE_DB_V33_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN kill_switch_strict_shared_ips INTEGER NOT NULL DEFAULT 0 \
CHECK(kill_switch_strict_shared_ips IN (0, 1))"];

/// Machine-wide `fake_ip_enabled` toggle on
/// `service_stability_config`, sibling of the v9/v13/v14/v17/v19 flags. When `1`
/// the resolver answers in-scope rule hosts with virtual addresses and the
/// per-SID codegen suppresses their real `/32` permits + blocks the leak paths.
/// Default `0` (off — fake-IP changes how names resolve, so it is opt-in).
/// Purely additive ALTER. DEV schema; wiped freely.
pub const STATE_DB_V34_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN fake_ip_enabled INTEGER NOT NULL DEFAULT 0 \
CHECK(fake_ip_enabled IN (0, 1))"];

/// Service-global traffic-statistics settings
/// singleton. Lives in the service-critical state DB (NOT the rebuildable
/// `nrr_traffic_stats.db`) so a rebuild of the ledger never loses the user's
/// config. `enabled` is the master accounting toggle (default ON);
/// `count_loopback` / `count_virtual` are the opt-in category toggles (default
/// OFF); `retention_days` bounds the daily-history sweep. The Today/Session
/// display period is a UI preference, not here. New dedicated table on purpose —
/// avoids growing the fragile multi-arg `service_stability_config::set`.
pub const STATE_DB_V35_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS traffic_stats_settings (
    id             INTEGER PRIMARY KEY CHECK (id = 1),
    enabled        INTEGER NOT NULL DEFAULT 1 CHECK(enabled IN (0, 1)),
    count_loopback INTEGER NOT NULL DEFAULT 0 CHECK(count_loopback IN (0, 1)),
    count_virtual  INTEGER NOT NULL DEFAULT 0 CHECK(count_virtual IN (0, 1)),
    retention_days INTEGER NOT NULL DEFAULT 365 CHECK(retention_days BETWEEN 7 AND 3650),
    updated_at     INTEGER NOT NULL DEFAULT 0
)"];

/// DNS-over-the-secondary-link toggle — `dns_via_secondary` on
/// `service_stability_config`, sibling of the v34 `fake_ip_enabled` flag. When
/// `1` AND the secondary adapter is up, the service's own upstream DNS queries
/// egress source-bound through the secondary link to public resolvers instead
/// of the primary provider's resolver (which can stub/poison answers). Default
/// `0` (off — opt-in). Purely additive ALTER. DEV schema; wiped freely.
pub const STATE_DB_V36_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN dns_via_secondary INTEGER NOT NULL DEFAULT 0 \
CHECK(dns_via_secondary IN (0, 1))"];

/// `fake_ip_heal_exclusions` — hostnames the VPN self-heal
/// excluded from fake-IP (a VPN client was seen reaching this server through
/// the relay). The live set is in-memory and empty on every service start, so
/// the FIRST connect attempt of a session paid one failed round through the
/// relay before the exclusion was re-learned. Persisting the learned hostnames
/// lets boot pre-seed the exclusion set and the first attempt go direct.
/// Additive like `vpn_bootstrap_endpoints`: a briefly-unseen server keeps its
/// row (re-learning refreshes `learned_at`). DEV schema; wiped freely.
pub const STATE_DB_V37_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS fake_ip_heal_exclusions (
    hostname   TEXT    NOT NULL PRIMARY KEY,
    learned_at INTEGER NOT NULL
)"];

/// Fast DNS answers — `dns_fast_answers` on
/// `service_stability_config`, sibling of the v36 `dns_via_secondary` flag.
/// When `1`, the Mode-B resolver answers a rule-host query IMMEDIATELY when
/// every answered address is already in the routable cache (its routes are
/// installed or converging), and only holds the answer for the reconcile
/// deadline when the answer introduces addresses the cache has never seen
/// (first contact — the one case where the app's first connect could race
/// the route install). Field measurement: 57% of held answers blew the
/// full deadline and a large share of clients abandoned the query, which
/// reads as "every site is slow". Default `1` (on). Purely
/// additive ALTER. DEV schema; wiped freely.
pub const STATE_DB_V38_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN dns_fast_answers INTEGER NOT NULL DEFAULT 1 \
CHECK(dns_fast_answers IN (0, 1))"];

/// Fake-IP UDP relay — `fake_ip_udp_relay` on
/// `service_stability_config`, sibling of the v34 `fake_ip_enabled` flag. When
/// `1`, the fake-IP pool permit admits UDP (QUIC/HTTP-3) into the pool instead
/// of hard-blocking it, so QUIC rides the relay's TUN stack the same way TCP
/// already does. Meaningful only alongside `fake_ip_enabled`. Default `0`
/// (off — "QUIC dies at connect, browser falls back to TCP" behaviour
/// is preserved until the user opts in). Purely additive ALTER. DEV schema;
/// wiped freely.
pub const STATE_DB_V39_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN fake_ip_udp_relay INTEGER NOT NULL DEFAULT 0 \
CHECK(fake_ip_udp_relay IN (0, 1))"];

/// Fake-IP instant reset — `fake_ip_instant_rst` on
/// `service_stability_config`, sibling of the v39 `fake_ip_udp_relay` flag.
/// Every VPN reconnect window hits
/// this path: when the relay's dial fails because the source-address policy
/// refused it (the secondary adapter is unresolved — dialing would leak via
/// the primary), the client is reset immediately. When `1` (default), that
/// stays instant. When `0`, ONLY that refusal class
/// is held and retried for a bounded window (~10 s) waiting for the secondary
/// to resolve before refusing as usual; a genuine network error still
/// fails fast. Meaningful only alongside `fake_ip_enabled`. Purely additive
/// ALTER. DEV schema; wiped freely.
pub const STATE_DB_V40_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN fake_ip_instant_rst INTEGER NOT NULL DEFAULT 1 \
CHECK(fake_ip_instant_rst IN (0, 1))"];

/// `vpn_client_apps` — executable paths of VPN client processes
/// whose role was VERIFIED by a kill-switch drop: the connection observer saw
/// OUR kill-switch/fail-closed Block drop a flow from a VPN-named process and
/// role-verified the dropping filter's spec id. Such a client's own primary-side
/// traffic (server handshake, connectivity checks against rotating provider
/// IPs) IS the tunnel's transport, so it earns a proactive app-scoped exemption
/// whenever a block-all posture arms — before the first drop of a session,
/// instead of one reactive per-IP exemption per rotated endpoint. Machine-wide
/// (an exe path is not per-SID), additive like `vpn_bootstrap_endpoints`:
/// re-learning refreshes `learned_at`; a bounded cap evicts the oldest rows.
/// Paths are compared case-insensitively (Windows file systems are). DEV
/// schema; wiped freely.
pub const STATE_DB_V41_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS vpn_client_apps (
    exe_path   TEXT    NOT NULL COLLATE NOCASE PRIMARY KEY,
    learned_at INTEGER NOT NULL
)"];

/// Auto-rules mode — `auto_rules_mode` on `secondary_block_policy`,
/// per-SID like every other field of that table (a user's own rule set is their
/// own; the machine-global `service_stability_config` would be the wrong home,
/// and its wire op is privileged whereas `route.policy.update` is open to GUI
/// and tray without elevation).
///
/// Governs what happens to companion domains discovered for a routed site whose
/// rules do not yet cover the CDN/media hosts it needs: `off` (do not collect),
/// `suggest` (collect and offer, apply nothing) or `auto` (apply and record in
/// the user's rules).
///
/// Stored as the wire slug itself (TEXT + CHECK), not an integer code — the
/// column is then self-documenting in a `.dump` and the wire/DB/GUI vocabulary
/// stays one string. Default `suggest`: never applies anything
/// on its own. Modelled as three slugs rather than a bool so a later default
/// flip needs no schema change. Purely additive ALTER. DEV schema; wiped freely.
pub const STATE_DB_V42_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN auto_rules_mode TEXT NOT NULL DEFAULT 'suggest' \
CHECK(auto_rules_mode IN ('off', 'suggest', 'auto'))"];

/// `auto_rule_dismissals` — companion-domain suggestions the user
/// explicitly refused ("Do not suggest").
///
/// A refusal is a decision the user made once, and the evidence that produced
/// the suggestion keeps accumulating, so without a durable record the same
/// rejected host would be offered again after every service restart. That is
/// the one outcome that turns this feature from helpful into nagging, which is
/// why this table exists. Pending (unanswered) suggestions have their own
/// durable table — see [`STATE_DB_V47_DDL`].
///
/// Keyed by `(sid, candidate_id)`: the id is derived from the SID + anchor +
/// proposed match, so it is stable across restarts and re-ticks, and one
/// user's refusal never silences another's suggestion. `anchor` /
/// `proposed_match` are stored alongside purely so the row is legible in a
/// `.dump` and so a future id-scheme change can re-derive rather than lose
/// refusals. A bounded cap evicts the oldest refusals. DEV schema; wiped
/// freely.
pub const STATE_DB_V43_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS auto_rule_dismissals (
    sid            TEXT    NOT NULL,
    candidate_id   TEXT    NOT NULL,
    anchor         TEXT    NOT NULL,
    proposed_match TEXT    NOT NULL,
    dismissed_at   INTEGER NOT NULL,
    PRIMARY KEY (sid, candidate_id)
)",
    "CREATE INDEX IF NOT EXISTS idx_auto_rule_dismissals_sid
     ON auto_rule_dismissals(sid, dismissed_at DESC)",
];

/// `app_observed_destinations` — destinations an application rule's
/// process has actually been seen connecting to, kept across service restarts.
///
/// An application routed over the additional link is pinned to that link for
/// EVERY destination, but the only thing that puts one of its destinations on
/// the link is a host route derived from an address something has already
/// observed. In-memory observation therefore starts every session empty, and the
/// app's first contact with each address is refused until the observation
/// arrives — correct (it never leaks) but repeated in full after every restart.
/// Persisting the set lets the next session install those routes BEFORE the
/// first connection.
///
/// Written only for applications the rule book routes over the additional link,
/// so the table can never describe an app the user never named. Keyed here by
/// the rule's own app pattern (`app_key`) and address, exactly as the codegen
/// queries it; a later step adds the owning `sid` to the key. `learned_at` is the last
/// time the address was confirmed in use; the reader admits only rows inside
/// the enforcement confirmation window, so an address the app stopped using
/// silently stops being seeded. A bounded per-app cap evicts the oldest rows.
/// DEV schema; wiped freely.
pub const STATE_DB_V44_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS app_observed_destinations (
    app_key    TEXT    NOT NULL COLLATE NOCASE,
    ip         TEXT    NOT NULL,
    learned_at INTEGER NOT NULL,
    PRIMARY KEY (app_key, ip)
)",
    "CREATE INDEX IF NOT EXISTS idx_app_observed_destinations_learned
     ON app_observed_destinations(app_key, learned_at DESC)",
];

/// Administrative rules lock — `allow_user_rule_edits` on
/// `service_stability_config`.
///
/// Deliberately machine-wide rather than per-SID: the whole point is to stop
/// the very user it restricts from lifting it, and a per-principal row is
/// writable by that principal. It therefore lives on the one singleton whose
/// wire operation already demands elevation, so the restricted account can
/// read the flag but can never write it.
///
/// `1` (the default) keeps today's behaviour — every user maintains their own
/// rule set. `0` freezes rule authoring for non-elevated callers: they keep
/// reading the administrator's baseline, and their own divergence is refused
/// at the service, so a hand-built client or a modified GUI hits the same
/// refusal the shipped one does. Purely additive ALTER. DEV schema; wiped
/// freely.
pub const STATE_DB_V45_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN allow_user_rule_edits INTEGER NOT NULL DEFAULT 1 \
CHECK(allow_user_rule_edits IN (0, 1))"];

/// Eager delivery-name suggestions — `auto_rules_eager_delivery_names` on
/// `secondary_block_policy`, sibling of the v42 `auto_rules_mode` slug and
/// per-SID for the same reason (a user's rule set is their own).
///
/// Companion discovery normally makes a delivery-shaped host (a CDN endpoint)
/// earn its suggestion across two visits in which the routed site dominates that
/// host's traffic. `1` drops that wait and offers such a host on its first
/// co-occurrence — faster, at the cost of occasionally naming a CDN that serves
/// the routed site and much else besides. `0` (the default) keeps the wait.
/// Only that one tier is affected. Purely additive ALTER. DEV schema; wiped
/// freely.
pub const STATE_DB_V46_DDL: &[&str] = &["ALTER TABLE secondary_block_policy \
ADD COLUMN auto_rules_eager_delivery_names INTEGER NOT NULL DEFAULT 0 \
CHECK(auto_rules_eager_delivery_names IN (0, 1))"];

/// `auto_rule_pending_candidates` — companion-domain suggestions still waiting
/// for an answer, kept across service restarts.
///
/// Superseded assumption: this table did not exist through v46 because a
/// pending suggestion was believed to re-derive itself from the next few
/// minutes of browsing, so only a refusal ([`STATE_DB_V43_DDL`]) needed to
/// survive a restart. In practice the set a user is meant to work through
/// accumulates over weeks — which sites need it, how many, since when — and
/// that composition does not come back from a few minutes of fresh traffic.
/// Pending suggestions are durable from here on; re-derivation still covers
/// the ordinary "service was down for an hour" case, it just no longer has to
/// cover "the user hasn't gotten around to reviewing these yet".
///
/// Keyed by `(sid, candidate_id)`, same identity scheme as
/// `auto_rule_dismissals`. `dto_json` holds the caller's serialized wire DTO
/// verbatim — this crate does not parse it, so a new DTO field never needs a
/// migration here. DEV schema; wiped freely.
pub const STATE_DB_V47_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS auto_rule_pending_candidates (
    sid            TEXT    NOT NULL,
    candidate_id   TEXT    NOT NULL,
    route          TEXT    NOT NULL,
    match_kind     TEXT    NOT NULL,
    dto_json       TEXT    NOT NULL,
    parked_at      INTEGER NOT NULL,
    PRIMARY KEY (sid, candidate_id)
)",
    "CREATE INDEX IF NOT EXISTS idx_auto_rule_pending_candidates_sid
     ON auto_rule_pending_candidates(sid, parked_at DESC)",
];

/// `auto_rule_dismissals.dto_json` — the offer as it stood when it was refused.
///
/// Undoing a refusal used to only lift the suppression, leaving the user to
/// wait for the observation feed to re-earn the offer — and it often never did,
/// because the evidence had aged out. Keeping the wire DTO makes "allow again"
/// put the row straight back where the user expects it. Same opaque-JSON deal
/// as the pending table: this crate never parses it. Purely additive ALTER;
/// rows written before it restore from `anchor` + `proposed_match` alone.
/// DEV schema; wiped freely.
pub const STATE_DB_V48_DDL: &[&str] = &["ALTER TABLE auto_rule_dismissals \
     ADD COLUMN dto_json TEXT NOT NULL DEFAULT ''"];

/// `block_notice_mutes` — durable "Do not show" choices for blocked-connection
/// notices (`nrr_domain::block_notice::Mute`).
///
/// Without this table a restart forgets every mute and the user is back to the
/// full drop-storm noise the episode folding was built to tame — the same
/// lesson auto-rule suggestions already learned. Storage stays a thin mirror
/// of the domain type: `BlockNoticeLedger::set_mutes` owns the policy, this
/// table only owns durability.
///
/// Keyed by `(sid, scope_kind, scope_value)` so re-muting the same host/app
/// replaces the existing row instead of piling up duplicates, and one user's
/// mute never silences another's notices. `scope_value` is empty only for the
/// `all` scope, enforced by the CHECK. `until_ms` NULL means indefinite,
/// mirroring `Mute::until_ms: Option<u64>`. A bounded per-SID cap evicts the
/// oldest mutes on overflow, same defense-in-depth as the other per-SID
/// tables. DEV schema; wiped freely.
pub const STATE_DB_V49_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS block_notice_mutes (
    sid         TEXT    NOT NULL,
    scope_kind  TEXT    NOT NULL CHECK(scope_kind IN ('host', 'app', 'all')),
    scope_value TEXT    NOT NULL DEFAULT '',
    until_ms    INTEGER,
    updated_at  INTEGER NOT NULL,
    CHECK ((scope_kind = 'all' AND scope_value = '')
        OR (scope_kind != 'all' AND scope_value != '')),
    PRIMARY KEY (sid, scope_kind, scope_value)
)",
    "CREATE INDEX IF NOT EXISTS idx_block_notice_mutes_sid
     ON block_notice_mutes(sid, updated_at DESC)",
];

/// ISP block-page rule candidates — `isp_block_candidates_enabled` on
/// `service_stability_config`. Added as an opt-in gate and never given a
/// reader; dropped again in v63, which is why this DDL stays: a database still
/// on an older version walks through it on the way up. DEV schema; wiped
/// freely.
pub const STATE_DB_V50_DDL: &[&str] = &["ALTER TABLE service_stability_config \
ADD COLUMN isp_block_candidates_enabled INTEGER NOT NULL DEFAULT 0 \
CHECK(isp_block_candidates_enabled IN (0, 1))"];

/// Mute by REASON — the fourth block-notice scope. The v49 CHECK enumerated the
/// three scopes that existed, so widening it means rebuilding the table;
/// existing rows are not carried over, which costs a user their current mutes
/// and nothing else. DEV schema; wiped freely.
pub const STATE_DB_V51_DDL: &[&str] = &[
    "DROP TABLE IF EXISTS block_notice_mutes",
    "CREATE TABLE block_notice_mutes (
    sid         TEXT    NOT NULL,
    scope_kind  TEXT    NOT NULL CHECK(scope_kind IN ('host', 'app', 'reason', 'all')),
    scope_value TEXT    NOT NULL DEFAULT '',
    until_ms    INTEGER,
    updated_at  INTEGER NOT NULL,
    CHECK ((scope_kind = 'all' AND scope_value = '')
        OR (scope_kind != 'all' AND scope_value != '')),
    PRIMARY KEY (sid, scope_kind, scope_value)
)",
    "CREATE INDEX IF NOT EXISTS idx_block_notice_mutes_sid
     ON block_notice_mutes(sid, updated_at DESC)",
];

/// Companion-domain evidence that survives a restart — `auto_rule_evidence`.
/// A proposal needs co-occurrence across two windows, and every restart used to
/// reset the count to zero: on a laptop that sleeps and restarts several times
/// a day the second window was never reached, so nothing was ever offered.
/// `snapshot_json` is opaque here, exactly like `auto_rule_pending.dto_json`.
/// Purely additive CREATE. DEV schema; wiped freely.
pub const STATE_DB_V52_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS auto_rule_evidence (
    sid           TEXT    NOT NULL PRIMARY KEY,
    snapshot_json TEXT    NOT NULL,
    updated_at    INTEGER NOT NULL
)"];

/// Per-principal decisions about LOCAL networks under the kill-switch —
/// `local_network_rules`.
///
/// One row per answer the user gave: a hypervisor segment they do not want
/// exempted (`allow = 0`), a network we cannot discover at all and they named
/// themselves (`origin = 'manual'`), or a plain confirmation of a discovered
/// one — stored too, because an answer that leaves no trace is asked again.
/// Purely additive CREATE. DEV schema; wiped freely.
pub const STATE_DB_V53_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS local_network_rules (
    sid        TEXT    NOT NULL,
    cidr       TEXT    NOT NULL,
    allow      INTEGER NOT NULL CHECK(allow IN (0, 1)),
    origin     TEXT    NOT NULL CHECK(origin IN ('manual', 'discovered')),
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (sid, cidr)
)"];

/// Main-link probing preferences on `secondary_block_policy` — v54.
///
/// `primary_probe_auto` is the opt-in that lets the service check on its own
/// instead of only when the user presses Check; the three bounds are what one
/// pass may cost. Stored per principal because both the permission and the
/// appetite for waiting are personal. Defaults match
/// `nrr_service_runtime::path_probe::ProbeLimits::default`.
pub const STATE_DB_V54_DDL: &[&str] = &[
    "ALTER TABLE secondary_block_policy ADD COLUMN primary_probe_auto INTEGER NOT NULL DEFAULT 0 CHECK(primary_probe_auto IN (0, 1))",
    "ALTER TABLE secondary_block_policy ADD COLUMN primary_probe_timeout_ms INTEGER NOT NULL DEFAULT 1500",
    "ALTER TABLE secondary_block_policy ADD COLUMN primary_probe_max_targets INTEGER NOT NULL DEFAULT 8",
    "ALTER TABLE secondary_block_policy ADD COLUMN primary_probe_repeat_secs INTEGER NOT NULL DEFAULT 300",
];

/// Sites the user says answer the MAIN link with a refusal — v55.
///
/// A connection that completes proves the packet arrives, not that the service
/// serves us: an assistant service answers a main-link address with "this address is not
/// served". Nothing on this machine can tell those apart without reading the
/// traffic, which we will not do — so the user says it, once, per site. The
/// consequence is narrow: that site's companion addresses stop being quietened
/// by "it answers on the main route".
/// Purely additive CREATE. DEV schema; wiped freely.
pub const STATE_DB_V55_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS refusing_anchors (
    sid       TEXT    NOT NULL,
    hostname  TEXT    NOT NULL,
    marked_at INTEGER NOT NULL,
    PRIMARY KEY (sid, hostname)
)"];

/// "Cut IPv6 while leak protection is on" — v56.
///
/// A host with an AAAA record has a second way out when the tunnel carries no
/// IPv6. Default ON; per-principal, because a network that needs v6 must be
/// able to say so.
pub const STATE_DB_V56_DDL: &[&str] = &["ALTER TABLE secondary_block_policy ADD COLUMN block_ipv6_when_protected INTEGER NOT NULL DEFAULT 1 CHECK(block_ipv6_when_protected IN (0, 1))"];

/// Backlog of block notices raised with nobody listening — v57.
///
/// The push channel is live-only. A user who runs the service without a tray
/// or a window was told nothing at all; these rows are what a surface shows
/// when one finally comes up, and they leave as soon as it has.
/// Purely additive CREATE. DEV schema; wiped freely.
pub const STATE_DB_V57_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS block_notice_journal (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    sid         TEXT    NOT NULL,
    raised_at   INTEGER NOT NULL,
    destination TEXT    NOT NULL,
    app         TEXT    NOT NULL,
    reason      TEXT    NOT NULL,
    attempts    INTEGER NOT NULL
)",
    "CREATE INDEX IF NOT EXISTS idx_block_notice_journal_sid
     ON block_notice_journal(sid, id)",
];

/// The adapter a local-network decision belongs to — v58.
///
/// A hypervisor switch renumbers its segment on every host reboot, so an answer
/// keyed by network alone dies with the network and the same question comes
/// back the next day. Keyed by adapter it survives the renumbering.
///
/// The DELETE drops the rows that cannot carry an adapter: a discovered network
/// the user confirmed is a confirmation of the automatic answer, and without an
/// adapter to inherit through it holds nothing. Refusals are kept — losing one
/// would silently reopen a segment the user closed.
/// DEV schema; wiped freely.
pub const STATE_DB_V58_DDL: &[&str] = &[
    "ALTER TABLE local_network_rules ADD COLUMN adapter TEXT NOT NULL DEFAULT ''",
    "DELETE FROM local_network_rules WHERE origin = 'discovered' AND allow = 1",
];

/// v59 — "stop asking about local networks I have not seen yet".
///
/// The answer is per adapter (v58), so a switch that renumbers stops asking
/// twice for the same adapter. It still asks once for each NEW adapter, and a
/// machine with hypervisors, WSL and a VPN grows those over time - which reads
/// as "it asks every time" even though every question is about something it
/// genuinely had not seen.
///
/// Off by default: opening a segment without asking is the user's call to make,
/// not ours to assume. When on, nothing is written - a discovered network is
/// simply reported as already answered, so the offer stays quiet while the list
/// in Settings still shows every network and lets any of them be refused.
/// Turning the option back off asks again, which is the honest behaviour for a
/// switch that decides on the user's behalf.
pub const STATE_DB_V59_DDL: &[&str] = &[
    "ALTER TABLE secondary_block_policy ADD COLUMN local_networks_auto_accept INTEGER NOT NULL      DEFAULT 0 CHECK(local_networks_auto_accept IN (0, 1))",
];

/// Drop the `active_revision` / `last_known_good` singletons.
///
/// Both were machine-wide rows from before policy became per-principal. The
/// enforcement path moved to `active_revision_pointer` and the rollback target
/// is derived from `revisions`, so nothing wrote them any more — but
/// `check_integrity` still read their `integrity_hash`, which means it verified
/// a hash it had written itself, in tables the system no longer used. It now
/// checks the live `revisions.row_hmac` instead, and these tables have no
/// remaining reader.
pub const STATE_DB_V60_DDL: &[&str] = &[
    "DROP TABLE IF EXISTS active_revision",
    "DROP TABLE IF EXISTS last_known_good",
];

/// The Zone-vs-ExactIp evaluation order, per principal.
///
/// The rule model documents it as a user setting ("Exact IP wins by default;
/// configurable"), the engine has honoured it since `ZonePriorityPolicy`
/// existed, and nothing ever supplied a value: both production callers passed
/// the default. Stored beside the other rule-affecting per-SID switches rather
/// than in device-local UI preferences, because it changes what the SERVICE
/// enforces.
pub const STATE_DB_V61_DDL: &[&str] = &[
    "ALTER TABLE secondary_block_policy ADD COLUMN zone_priority_over_ip INTEGER NOT NULL      DEFAULT 0 CHECK(zone_priority_over_ip IN (0, 1))",
];

/// State DB v62. Signs the active-revision pointer.
///
/// Every `revisions` row carries a `row_hmac`, so editing one out of band is
/// caught — but WHICH revision is active lived in an unsigned table. Moving the
/// pointer therefore switched the enforced rule set silently: the revisions it
/// pointed between both verified perfectly, and integrity had nothing to say.
///
/// The column mirrors the one on `revisions`, so the same verification path
/// covers both and no second alarm mechanism is introduced.
pub const STATE_DB_V62_DDL: &[&str] =
    &["ALTER TABLE active_revision_pointer ADD COLUMN row_hmac BLOB NOT NULL DEFAULT x''"];

/// Drops `isp_block_candidates_enabled` from `service_stability_config`.
///
/// It was added as an opt-in gate for the provider-block offers and never
/// acquired a reader: the offers are already gated twice, by the principal's
/// auto-rules mode and by a confirmed connection to the censored host. A third
/// switch nothing consults is a setting that cannot be wrong, only misleading —
/// a run spent time asking whether it was what kept the offers away.
///
/// The column carries a CHECK, which SQLite cannot drop with `ALTER`, so the
/// table is rebuilt. Settings are carried over: unlike a wiped mute list, these
/// are the service's own knobs and losing them changes how it runs.
pub const STATE_DB_V63_DDL: &[&str] = &[
    "CREATE TABLE service_stability_config_v63 (
    id                   INTEGER PRIMARY KEY CHECK(id = 1),
    ipc_accept_kind      TEXT    NOT NULL CHECK(ipc_accept_kind IN
                              ('recoverable', 'critical')),
    ipc_max_restarts     INTEGER CHECK(ipc_max_restarts IS NULL
                              OR ipc_max_restarts BETWEEN 1 AND 100),
    ipc_backoff_base_ms  INTEGER CHECK(ipc_backoff_base_ms IS NULL
                              OR ipc_backoff_base_ms BETWEEN 50 AND 5000),
    ipc_backoff_cap_ms   INTEGER CHECK(ipc_backoff_cap_ms IS NULL
                              OR ipc_backoff_cap_ms BETWEEN 1000 AND 60000),
    set_by_sid           TEXT,
    updated_at           INTEGER NOT NULL,
    verbose_logging      INTEGER NOT NULL DEFAULT 0 CHECK(verbose_logging IN (0, 1)),
    conn_trace_ndjson    INTEGER NOT NULL DEFAULT 0 CHECK(conn_trace_ndjson IN (0, 1)),
    conn_trace_gui       INTEGER NOT NULL DEFAULT 0 CHECK(conn_trace_gui IN (0, 1)),
    rule_scope_service_driven INTEGER NOT NULL DEFAULT 1
                              CHECK(rule_scope_service_driven IN (0, 1)),
    routing_stop_policy  TEXT NOT NULL DEFAULT 'teardown'
                              CHECK(routing_stop_policy IN ('teardown', 'persist')),
    cache_refresh_interval_secs INTEGER NOT NULL DEFAULT 300
                              CHECK(cache_refresh_interval_secs BETWEEN 60 AND 86400),
    enforcement_mode     INTEGER NOT NULL DEFAULT 0 CHECK(enforcement_mode IN (0, 1)),
    secondary_liveness_window_secs INTEGER NOT NULL DEFAULT 0
                              CHECK(secondary_liveness_window_secs BETWEEN 0 AND 3600),
    fake_ip_enabled      INTEGER NOT NULL DEFAULT 0 CHECK(fake_ip_enabled IN (0, 1)),
    dns_via_secondary    INTEGER NOT NULL DEFAULT 0 CHECK(dns_via_secondary IN (0, 1)),
    dns_fast_answers     INTEGER NOT NULL DEFAULT 1 CHECK(dns_fast_answers IN (0, 1)),
    fake_ip_udp_relay    INTEGER NOT NULL DEFAULT 0 CHECK(fake_ip_udp_relay IN (0, 1)),
    fake_ip_instant_rst  INTEGER NOT NULL DEFAULT 1 CHECK(fake_ip_instant_rst IN (0, 1)),
    allow_user_rule_edits INTEGER NOT NULL DEFAULT 1
                              CHECK(allow_user_rule_edits IN (0, 1)),
    CHECK (
        (ipc_accept_kind = 'recoverable'
            AND ipc_max_restarts    IS NOT NULL
            AND ipc_backoff_base_ms IS NOT NULL
            AND ipc_backoff_cap_ms  IS NOT NULL)
        OR
        (ipc_accept_kind = 'critical'
            AND ipc_max_restarts    IS NULL
            AND ipc_backoff_base_ms IS NULL
            AND ipc_backoff_cap_ms  IS NULL)
    )
)",
    "INSERT INTO service_stability_config_v63 (
    id, ipc_accept_kind, ipc_max_restarts, ipc_backoff_base_ms, ipc_backoff_cap_ms,
    set_by_sid, updated_at, verbose_logging, conn_trace_ndjson, conn_trace_gui,
    rule_scope_service_driven, routing_stop_policy, cache_refresh_interval_secs,
    enforcement_mode, secondary_liveness_window_secs, fake_ip_enabled,
    dns_via_secondary, dns_fast_answers, fake_ip_udp_relay, fake_ip_instant_rst,
    allow_user_rule_edits)
SELECT id, ipc_accept_kind, ipc_max_restarts, ipc_backoff_base_ms, ipc_backoff_cap_ms,
    set_by_sid, updated_at, verbose_logging, conn_trace_ndjson, conn_trace_gui,
    rule_scope_service_driven, routing_stop_policy, cache_refresh_interval_secs,
    enforcement_mode, secondary_liveness_window_secs, fake_ip_enabled,
    dns_via_secondary, dns_fast_answers, fake_ip_udp_relay, fake_ip_instant_rst,
    allow_user_rule_edits
FROM service_stability_config",
    "DROP TABLE service_stability_config",
    "ALTER TABLE service_stability_config_v63 RENAME TO service_stability_config",
];

/// Short-name completion for a connection that announces no domain: the
/// user's opt-in and the domain they named. Per-SID like the other
/// suggestion settings. DEV schema; wiped freely.
pub const STATE_DB_V64_DDL: &[&str] = &[
    "ALTER TABLE secondary_block_policy ADD COLUMN short_name_completion INTEGER NOT NULL \
     DEFAULT 0 CHECK(short_name_completion IN (0, 1))",
    "ALTER TABLE secondary_block_policy ADD COLUMN short_name_suffix TEXT NOT NULL \
     DEFAULT '' CHECK(length(short_name_suffix) <= 253)",
];

/// Who started the blocked program, as image names, newline-separated — a
/// notice raised with no surface up carries the same answer the live one does.
/// DEV schema; wiped freely.
pub const STATE_DB_V65_DDL: &[&str] = &["ALTER TABLE block_notice_journal ADD COLUMN launched_by \
     TEXT NOT NULL DEFAULT '' CHECK(length(launched_by) <= 2048)"];

/// Drop `integrity_log` and `apply_snapshots`. Neither table has had a
/// production writer since `record_integrity_check` and the snapshot
/// repository above it were removed unused.
pub const STATE_DB_V66_DDL: &[&str] = &[
    "DROP INDEX IF EXISTS idx_integrity_log_checked",
    "DROP INDEX IF EXISTS idx_apply_snapshots_created",
    "DROP TABLE IF EXISTS integrity_log",
    "DROP TABLE IF EXISTS apply_snapshots",
];

/// Verbose logging becomes a window with an end instead of a switch left on.
/// The flag goes; a timed window keeps its absolute deadline, and "until the
/// service restarts" is never stored. A flag that was on reads as normal
/// logging afterwards. DEV schema; wiped freely.
pub const STATE_DB_V67_DDL: &[&str] = &[
    "ALTER TABLE service_stability_config DROP COLUMN verbose_logging",
    "ALTER TABLE service_stability_config ADD COLUMN verbose_until_ms INTEGER      CHECK(verbose_until_ms IS NULL OR verbose_until_ms > 0)",
];

/// Writing the connection trace to the log becomes a window with an end, the
/// same as verbose logging: the flag goes, a timed window keeps its absolute
/// deadline, and "until the service restarts" is never stored. A switch that
/// was on reads as off afterwards. DEV schema; wiped freely.
pub const STATE_DB_V68_DDL: &[&str] = &[
    "ALTER TABLE service_stability_config DROP COLUMN conn_trace_ndjson",
    "ALTER TABLE service_stability_config ADD COLUMN conn_trace_ndjson_until_ms INTEGER \
     CHECK(conn_trace_ndjson_until_ms IS NULL OR conn_trace_ndjson_until_ms > 0)",
];

/// Mute a whole notice kind ("don't show") — a fifth scope beside the block
/// ones. Widening the CHECK means rebuilding the table; the rows are copied
/// across, so nobody loses a mute. DEV schema; wiped freely.
pub const STATE_DB_V69_DDL: &[&str] = &[
    "CREATE TABLE block_notice_mutes_v69 (
    sid         TEXT    NOT NULL,
    scope_kind  TEXT    NOT NULL CHECK(scope_kind IN ('host', 'app', 'reason', 'all', 'notice')),
    scope_value TEXT    NOT NULL DEFAULT '',
    until_ms    INTEGER,
    updated_at  INTEGER NOT NULL,
    CHECK ((scope_kind = 'all' AND scope_value = '')
        OR (scope_kind != 'all' AND scope_value != '')),
    PRIMARY KEY (sid, scope_kind, scope_value)
)",
    "INSERT INTO block_notice_mutes_v69 (sid, scope_kind, scope_value, until_ms, updated_at)
     SELECT sid, scope_kind, scope_value, until_ms, updated_at FROM block_notice_mutes",
    "DROP TABLE block_notice_mutes",
    "ALTER TABLE block_notice_mutes_v69 RENAME TO block_notice_mutes",
    "CREATE INDEX IF NOT EXISTS idx_block_notice_mutes_sid
     ON block_notice_mutes(sid, updated_at DESC)",
];

/// Application rules take every address their program uses, even one the other
/// link's address rules name. Per-SID, off by default. DEV schema; wiped freely.
pub const STATE_DB_V70_DDL: &[&str] = &[
    "ALTER TABLE secondary_block_policy ADD COLUMN app_rules_take_all_addresses      INTEGER NOT NULL DEFAULT 0 CHECK(app_rules_take_all_addresses IN (0, 1))",
];

/// The DoH/DoT lockdown decides itself by default: on while the user has rules
/// for the additional route. A user who had switched it on by hand keeps that
/// choice. DEV schema; wiped freely.
pub const STATE_DB_V71_DDL: &[&str] = &[
    "ALTER TABLE secondary_block_policy ADD COLUMN doh_lockdown_auto INTEGER NOT NULL \
     DEFAULT 1 CHECK(doh_lockdown_auto IN (0, 1))",
    "UPDATE secondary_block_policy SET doh_lockdown_auto = 0 WHERE doh_lockdown_enabled = 1",
];

/// Machine-wide suffixes of home and local networks: names under them are
/// left to the network's own resolver. Pre-filled; an administrator edits the
/// list. DEV schema; wiped freely.
pub const STATE_DB_V72_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS local_dns_suffixes (
    suffix     TEXT    PRIMARY KEY CHECK(length(suffix) BETWEEN 1 AND 253),
    updated_at INTEGER NOT NULL
) WITHOUT ROWID",
    "INSERT OR IGNORE INTO local_dns_suffixes (suffix, updated_at) VALUES \
     ('home.arpa', 0), ('lan', 0), ('local', 0), ('fritz.box', 0)",
];

/// What WSL (and Docker Desktop on it) gets while the tunnel is down: '' (not
/// answered yet, behaves as the computer), 'as-computer' or 'unprotected'.
pub const STATE_DB_V73_DDL: &[&str] = &[
    "ALTER TABLE secondary_block_policy ADD COLUMN forwarded_outage TEXT NOT NULL DEFAULT '' \
     CHECK(forwarded_outage IN ('', 'as-computer', 'unprotected'))",
];

/// What the administrator chose at install time for the whole machine: where
/// additional-route rules go while no additional connection is bound, and the
/// behaviour mode a user's first saved policy starts from.
pub const STATE_DB_V74_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS install_policy (id INTEGER PRIMARY KEY CHECK(id = 1), secondary_unset TEXT NOT NULL DEFAULT 'direct' CHECK(secondary_unset IN ('direct', 'block')), default_route_mode TEXT NOT NULL DEFAULT '' CHECK(default_route_mode IN ('', 'prefer-primary', 'prefer-secondary-when-available', 'strict-secondary-fail-closed')), updated_at INTEGER NOT NULL)",
];

/// Remembered application destinations get an owner: `sid` is the user whose
/// program used the address, '' a machine-wide store that keeps no owner. The
/// key gains it, so the table is rebuilt; every earlier row was written by a
/// machine-wide store and keeps ''.
pub const STATE_DB_V75_DDL: &[&str] = &[
    "CREATE TABLE app_observed_destinations_v75 (
    sid TEXT NOT NULL,
    app_key TEXT NOT NULL COLLATE NOCASE,
    ip TEXT NOT NULL,
    learned_at INTEGER NOT NULL,
    PRIMARY KEY (sid, app_key, ip)
)",
    "INSERT INTO app_observed_destinations_v75 (sid, app_key, ip, learned_at)
     SELECT '', app_key, ip, learned_at FROM app_observed_destinations",
    "DROP TABLE app_observed_destinations",
    "ALTER TABLE app_observed_destinations_v75 RENAME TO app_observed_destinations",
    "CREATE INDEX IF NOT EXISTS idx_app_observed_destinations_learned
     ON app_observed_destinations(sid, app_key, learned_at DESC)",
];

/// Each user's connection-history choices. Kept here rather than beside the
/// history, whose file is rebuilt when damaged: a rebuild must never turn a
/// history the user switched off back on. No row means the defaults.
pub const STATE_DB_V76_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS conn_history_prefs (
    sid            TEXT    PRIMARY KEY,
    enabled        INTEGER NOT NULL CHECK(enabled IN (0, 1)),
    retention_days INTEGER NOT NULL CHECK(retention_days BETWEEN 1 AND 30),
    updated_at     INTEGER NOT NULL
) WITHOUT ROWID"];

/// Confirmed overrides of the protection of system programs and folders, one
/// per user, rule value and effect. Signed with the revision key: an unsigned
/// or altered row lifts no protection. `expires_at` NULL is "until revoked".
/// An emergency network reset run while the service is stopped moves every
/// override into the second table, which the next start audits and clears.
pub const STATE_DB_V77_DDL: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS override_grants (
    sid        TEXT    NOT NULL,
    rule_value TEXT    NOT NULL,
    effect     TEXT    NOT NULL CHECK(effect IN ('deny', 'secondary')),
    reason     TEXT    NOT NULL,
    critical   TEXT    NOT NULL DEFAULT '',
    accounts   TEXT    NOT NULL DEFAULT '',
    programs   INTEGER NOT NULL DEFAULT 0 CHECK(programs >= 0),
    granted_by TEXT    NOT NULL,
    granted_at INTEGER NOT NULL,
    expires_at INTEGER,
    row_hmac   BLOB    NOT NULL,
    PRIMARY KEY (sid, rule_value, effect)
) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS override_revocations_pending (
    sid        TEXT    NOT NULL,
    rule_value TEXT    NOT NULL,
    effect     TEXT    NOT NULL,
    revoked_at INTEGER NOT NULL,
    cause      TEXT    NOT NULL
)",
];

/// Remembered tunnel servers get an owner: `sid` is the user whose links showed
/// the server, '' a machine-wide set that keeps no owner. The key gains it, so
/// the table is rebuilt; every earlier row was written by a machine-wide
/// memory and keeps ''.
pub const STATE_DB_V78_DDL: &[&str] = &[
    "CREATE TABLE vpn_bootstrap_endpoints_v78 (sid TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL, port INTEGER, protocol TEXT, source TEXT NOT NULL CHECK(source IN ('observed', 'manual')), learned_at INTEGER NOT NULL, PRIMARY KEY (sid, ip, source))",
    "INSERT INTO vpn_bootstrap_endpoints_v78 (sid, ip, port, protocol, source, learned_at) SELECT '', ip, port, protocol, source, learned_at FROM vpn_bootstrap_endpoints",
    "DROP TABLE vpn_bootstrap_endpoints",
    "ALTER TABLE vpn_bootstrap_endpoints_v78 RENAME TO vpn_bootstrap_endpoints",
];

/// The opt-in block toggle was never read by enforcement (fail-closed arms from
/// the kill-switch posture alone); its column goes.
pub const STATE_DB_V79_DDL: &[&str] =
    &["ALTER TABLE secondary_block_policy DROP COLUMN block_secondary_when_unavailable"];

/// Four leak-protection settings become one choice, mapped from what each user
/// had and never weaker: everything for the strict mode, whatever its guard
/// said (the user picked it for "no leaks"); otherwise off unless the guard was
/// on and failed closed; everything when it also blocked all, blocked
/// unresolved traffic, or ran under a full default route; otherwise the routed
/// sites; a strict user with no policy row gets one, with the app's defaults
/// where the column defaults differ. The mapping reads the old mode, so it runs
/// before the strict mode folds into the additional default route. An
/// install-time strict mode becomes the additional route plus a floor of
/// everything for each new user's first policy. The IPv6 toggle never had a
/// reader. The mode tables are rebuilt to tighten their CHECKs.
pub const STATE_DB_V80_DDL: &[&str] = &[
    "ALTER TABLE secondary_block_policy ADD COLUMN leak_protection TEXT NOT NULL DEFAULT 'off' CHECK(leak_protection IN ('off', 'sites', 'everything'))",
    "UPDATE secondary_block_policy SET leak_protection = CASE WHEN (SELECT b.mode FROM behavior_mode b WHERE b.sid = secondary_block_policy.sid) = 'strict-secondary-fail-closed' THEN 'everything' WHEN kill_switch_enabled <> 1 OR kill_switch_fail_closed <> 1 THEN 'off' WHEN kill_switch_block_all = 1 OR mode_a_coverage_strategy = 1 OR COALESCE((SELECT b.mode FROM behavior_mode b WHERE b.sid = secondary_block_policy.sid), 'prefer-primary') <> 'prefer-primary' THEN 'everything' ELSE 'sites' END",
    "INSERT INTO secondary_block_policy (sid, leak_protection, include_subdomains, allow_dns_over_primary, updated_at) SELECT b.sid, 'everything', 1, 1, b.updated_at FROM behavior_mode b WHERE b.mode = 'strict-secondary-fail-closed' AND NOT EXISTS (SELECT 1 FROM secondary_block_policy p WHERE p.sid = b.sid)",
    "ALTER TABLE secondary_block_policy DROP COLUMN kill_switch_enabled",
    "ALTER TABLE secondary_block_policy DROP COLUMN kill_switch_fail_closed",
    "ALTER TABLE secondary_block_policy DROP COLUMN kill_switch_block_all",
    "ALTER TABLE secondary_block_policy DROP COLUMN mode_a_coverage_strategy",
    "ALTER TABLE secondary_block_policy DROP COLUMN block_ipv6_when_protected",
    "CREATE TABLE behavior_mode_v80 (sid TEXT PRIMARY KEY, mode TEXT NOT NULL CHECK(mode IN ('prefer-primary', 'prefer-secondary-when-available')), updated_at INTEGER NOT NULL)",
    "INSERT INTO behavior_mode_v80 (sid, mode, updated_at) SELECT sid, CASE mode WHEN 'strict-secondary-fail-closed' THEN 'prefer-secondary-when-available' ELSE mode END, updated_at FROM behavior_mode",
    "DROP TABLE behavior_mode",
    "ALTER TABLE behavior_mode_v80 RENAME TO behavior_mode",
    "CREATE TABLE install_policy_v80 (id INTEGER PRIMARY KEY CHECK(id = 1), secondary_unset TEXT NOT NULL DEFAULT 'direct' CHECK(secondary_unset IN ('direct', 'block')), default_route_mode TEXT NOT NULL DEFAULT '' CHECK(default_route_mode IN ('', 'prefer-primary', 'prefer-secondary-when-available')), default_leak_protection TEXT NOT NULL DEFAULT 'off' CHECK(default_leak_protection IN ('off', 'sites', 'everything')), updated_at INTEGER NOT NULL)",
    "INSERT INTO install_policy_v80 (id, secondary_unset, default_route_mode, default_leak_protection, updated_at) SELECT id, secondary_unset, CASE default_route_mode WHEN 'strict-secondary-fail-closed' THEN 'prefer-secondary-when-available' ELSE default_route_mode END, CASE default_route_mode WHEN 'strict-secondary-fail-closed' THEN 'everything' ELSE 'off' END, updated_at FROM install_policy",
    "DROP TABLE install_policy",
    "ALTER TABLE install_policy_v80 RENAME TO install_policy",
];

/// The automatic external-address check of the additional route becomes an
/// opt-in. Every existing row starts off: the check sends a request through
/// the tunnel, and nobody chose it.
pub const STATE_DB_V81_DDL: &[&str] = &["ALTER TABLE secondary_block_policy ADD COLUMN external_address_auto_check INTEGER NOT NULL DEFAULT 0 CHECK(external_address_auto_check IN (0, 1))"];

/// The gateways of another VPN each user let through leak protection, by
/// address. Per user: one person's answer never opens a hole for another.
pub const STATE_DB_V82_DDL: &[&str] = &["CREATE TABLE IF NOT EXISTS vpn_gateway_confirmations (sid TEXT NOT NULL, address TEXT NOT NULL, program TEXT NOT NULL DEFAULT '', confirmed_at INTEGER NOT NULL, PRIMARY KEY (sid, address))"];

/// A pause can end on its own: at a wall-clock moment, or with the service's
/// next start. Existing pauses keep lasting until the user lifts them.
/// Shared addresses stay pinned by default: a page can point a name of its
/// own at a rule host's address, and with the smart exemption one such name
/// took that address out of the leak protection. Every row turns strict once;
/// the user may turn it off again.
pub const STATE_DB_V84_DDL: &[&str] =
    &["UPDATE secondary_block_policy SET kill_switch_strict_shared_ips = 1"];

/// The automatic external-address check is on by default. A stored off cannot
/// tell a user who switched it off from one who never chose, so every row
/// turns on once; the user may switch it off again.
pub const STATE_DB_V85_DDL: &[&str] =
    &["UPDATE secondary_block_policy SET external_address_auto_check = 1"];

pub const STATE_DB_V83_DDL: &[&str] = &[
    "ALTER TABLE routing_pause_state ADD COLUMN resumes_at_ms INTEGER",
    "ALTER TABLE routing_pause_state ADD COLUMN until_restart INTEGER NOT NULL DEFAULT 0 CHECK(until_restart IN (0, 1))",
];

pub const STATE_DB_V86_DDL: &[&str] = &["CREATE TABLE browser_policy_profiles (
    sid TEXT NOT NULL CHECK(length(sid) > 0),
    scope_kind TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    language TEXT CHECK(length(language) <= 63),
    timezone TEXT CHECK(length(timezone) <= 127),
    webrtc TEXT CHECK(webrtc IN ('', 'disable-non-proxied-udp')),
    PRIMARY KEY (sid, scope_kind, scope_key),
    CHECK((scope_kind = 'global' AND scope_key = '') OR
          (scope_kind = 'route' AND scope_key IN ('primary', 'secondary')) OR
          (scope_kind = 'site' AND length(scope_key) BETWEEN 1 AND 253)),
    CHECK(language IS NOT NULL OR timezone IS NOT NULL OR webrtc IS NOT NULL)
) STRICT"];
