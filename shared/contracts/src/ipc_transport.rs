use serde::{Deserialize, Serialize};

use crate::ipc::IpcOperationName;

/// Local IPC transport mechanism. The wire codec (4-byte BE u32 length +
/// UTF-8 JSON, `IPC_MAX_MESSAGE_BYTES`) is identical across variants — only
/// the OS mechanism that carries the framed bytes differs. The active
/// variant is selected per-OS via [`IPC_TRANSPORT_KIND`]; this is the
/// policy/mechanism seam for cross-platform IPC, NOT a runtime choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcTransportKind {
    /// Windows `\\.\pipe\…` named pipe, DACL-protected, message mode.
    WindowsNamedPipes,
    /// Unix `AF_UNIX` filesystem socket, `0700`-dir protected, peer-cred
    /// (`SO_PEERCRED` → uid) for caller identity.
    UnixDomainSocket,
}

/// Canonical error codes exposed in the response envelope. The
/// transport layer never invents new codes; everything funnels
/// through this enum. Defined here (not in `nrr-service-runtime`) so
/// that `nrr-ipc-client` (forbidden from depending on
/// `nrr-service-runtime`) can preserve the typed code instead of
/// collapsing every server failure into a generic catch-all.
/// `nrr-service-runtime` re-exports this enum under its own path for
/// existing call sites.
///
/// Wire format: serde-encoded as `snake_case` (e.g. `"forbidden"`,
/// `"precondition_failed"`, `"recovery_required"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpcErrorCode {
    /// Caller could not be authenticated (no/invalid token).
    Unauthorized,
    /// Caller is authenticated but is not allowed to invoke this
    /// operation class (typically: non-admin GUI tries a privileged
    /// mutation).
    Forbidden,
    /// An administrator has frozen rule authoring on this machine and the
    /// caller is not elevated. Distinct from [`Self::Forbidden`] on purpose:
    /// this is the one refusal a client must render as a durable, explained
    /// state (rules read-only, edit affordances disabled) rather than as a
    /// transient failure of the attempted action. It is returned by every
    /// rule-changing operation — submit, preset import, reset-to-baseline,
    /// rollback — so a client that maps this code once covers all of them.
    RulesLocked,
    /// A change was refused because a blocking security alert awaits
    /// acknowledgement. Not `Forbidden`: elevation does not cure it, and the
    /// client has to send the user to the alert rather than to a UAC prompt.
    SecurityAlertUnacknowledged,
    /// Request envelope's `protocol_version` is incompatible with
    /// this service binary. Client should call `ContractNegotiate`.
    InvalidVersion,
    /// Envelope failed schema validation (missing field, wrong
    /// type, payload too big, etc.).
    MalformedRequest,
    /// Service is busy with another mutation for this caller class
    /// and rejected the request to avoid conflicts. Client may
    /// retry after backing off.
    BusyConflict,
    /// A documented precondition was violated (e.g. mutation
    /// submitted before review confirmation).
    PreconditionFailed,
    /// The confirmation token of a prior dry-run outlived its TTL. The client
    /// re-runs the review; kept apart from [`Self::PreconditionFailed`] so no
    /// client has to read the message to tell the two apart.
    ConfirmationExpired,
    /// The confirmation token was never issued, already spent or collected.
    ConfirmationUnknown,
    /// Service is in `Degraded` health and cannot fulfil the
    /// request right now. Caller should observe `ServiceHealth`
    /// and retry.
    ServiceDegraded,
    /// Service is in `RecoveryRequired` and requires user action
    /// before privileged operations resume. The error payload
    /// carries the recovery action slug.
    RecoveryRequired,
    /// The service does not know the requested operation: a client newer than
    /// the service. The connection stays open; the client tells the user to
    /// restart or update the service.
    UnsupportedOperation,
    /// The answer did not fit one frame. The operation itself ran, so a mutating
    /// request may have taken effect; the client refreshes instead of retrying.
    ResponseTooLarge,
    /// Catch-all for unexpected internal failures. The payload
    /// carries a diagnostic id so an operator can correlate with
    /// the audit trail; no implementation detail is leaked.
    Internal,
}

impl IpcErrorCode {
    /// Every variant; the `client_error_codes` contract test reads the enum
    /// body and fails on a variant missing here.
    pub const ALL: [Self; 15] = [
        Self::Unauthorized,
        Self::Forbidden,
        Self::RulesLocked,
        Self::SecurityAlertUnacknowledged,
        Self::InvalidVersion,
        Self::MalformedRequest,
        Self::BusyConflict,
        Self::PreconditionFailed,
        Self::ConfirmationExpired,
        Self::ConfirmationUnknown,
        Self::ServiceDegraded,
        Self::RecoveryRequired,
        Self::UnsupportedOperation,
        Self::ResponseTooLarge,
        Self::Internal,
    ];

    /// The code as a client receives it: kebab-case, the `errors.<slug>`
    /// locale key. Not the serde spelling, which is the envelope's.
    pub const fn client_slug(self) -> &'static str {
        match self {
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::RulesLocked => RULES_LOCKED_CLIENT_SLUG,
            Self::SecurityAlertUnacknowledged => SECURITY_ALERT_UNACKNOWLEDGED_CLIENT_SLUG,
            Self::InvalidVersion => "invalid-version",
            Self::MalformedRequest => "malformed-request",
            Self::BusyConflict => "busy-conflict",
            Self::PreconditionFailed => "precondition-failed",
            Self::ConfirmationExpired => "confirmation-expired",
            Self::ConfirmationUnknown => "confirmation-unknown",
            Self::ServiceDegraded => "service-degraded",
            Self::RecoveryRequired => "recovery-required",
            Self::UnsupportedOperation => "unsupported-operation",
            Self::ResponseTooLarge => "response-too-large",
            Self::Internal => "internal",
        }
    }
}

impl IpcTransportKind {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::WindowsNamedPipes => "windows-named-pipes",
            Self::UnixDomainSocket => "unix-domain-socket",
        }
    }
}

/// Transport mechanism for the host OS. Windows uses named pipes; every
/// Unix target (Linux, macOS) uses an `AF_UNIX` socket. Selected at compile
/// time — there is exactly one correct mechanism per OS, so this is a `cfg`
/// seam, not a feature flag.
#[cfg(windows)]
pub const IPC_TRANSPORT_KIND: IpcTransportKind = IpcTransportKind::WindowsNamedPipes;
#[cfg(unix)]
pub const IPC_TRANSPORT_KIND: IpcTransportKind = IpcTransportKind::UnixDomainSocket;

/// Canonical local IPC endpoint address for the `service-v1` protocol,
/// selected per-OS mechanism. Both ends — the client (`nrr-ipc-client`) and
/// the service — MUST derive their address from here so the two can never
/// drift. The `-v1` / `service-v1` version suffix lets a future protocol
/// migration bind a fresh address without colliding with running clients
/// during an upgrade.
///
/// - Windows: a DACL-protected named pipe under `\\.\pipe\NetRuleRouter\`.
/// - Unix: a filesystem socket under `/run/netrulerouter/` (the parent dir
///   carries the `0700` owner-only protection the pipe DACL provides on
///   Windows).
///
/// The product name inside both spellings is the one in
/// [`crate::product_identity`]. It is written out here because a `const` string
/// cannot be concatenated on stable Rust without pulling in another crate, and
/// `the_endpoint_address_is_built_from_the_product_identity` is what holds the
/// two together — this crate IS the identity SSOT, so its own address
/// disagreeing with it is the one drift no other module can catch.
#[cfg(windows)]
pub const SERVICE_ENDPOINT_ADDRESS: &str = r"\\.\pipe\NetRuleRouter\service-v1";
#[cfg(unix)]
pub const SERVICE_ENDPOINT_ADDRESS: &str = "/run/netrulerouter/service-v1.sock";

/// Access a client requests when it opens the service pipe:
/// `FILE_GENERIC_READ | FILE_WRITE_DATA`. `GENERIC_WRITE` would also ask for
/// `FILE_APPEND_DATA`, which on a pipe means "create an instance" — the one
/// right the pipe DACL withholds from users, so such an open is refused.
#[cfg(windows)]
pub const SERVICE_PIPE_CLIENT_ACCESS: u32 = 0x0012_008B;

/// The rules-lock refusal as CLIENTS spell it.
///
/// Two spellings of one condition are legitimate here — the envelope carries
/// serde's `snake_case` [`IpcErrorCode::RulesLocked`], while the client-facing
/// slug and the `code` field of a failed mutation are kebab — but they were
/// two hand-typed literals in two crates, one of them documented as
/// "mirrors" the other while differing from it. Both sides read this
/// constant instead, so a rename cannot silently split the durable
/// rules-read-only state into two unrelated errors.
pub const RULES_LOCKED_CLIENT_SLUG: &str = "rules-locked";

/// [`IpcErrorCode::SecurityAlertUnacknowledged`] as clients spell it — also the
/// `code` of a mutation the executor's own alert gate failed, so both refusals
/// reach the window as one condition.
pub const SECURITY_ALERT_UNACKNOWLEDGED_CLIENT_SLUG: &str = "security-alert-unacknowledged";

/// A terminal client was refused a privileged operation and nobody could be
/// asked for the rights (no authentication agent, no authority). The
/// `Forbidden` refusal's message begins with this slug, so the terminal knows
/// the refusal is the elevation gate's — the one it may try to lift by asking —
/// without parsing prose.
pub const TERMINAL_NEEDS_ELEVATION_CLIENT_SLUG: &str = "terminal-needs-elevation";

/// The user was asked for administrator rights and did not grant them, or the
/// authority said no. A terminal's `Forbidden` refusal begins with it; the
/// window's launcher reports a dismissed UAC prompt under the same slug.
pub const ELEVATION_DECLINED_CLIENT_SLUG: &str = "uac-declined";

/// Locale key wording [`TERMINAL_NEEDS_ELEVATION_CLIENT_SLUG`] for this host:
/// the remedy is `sudo` on Unix and an administrator terminal on Windows.
pub const fn terminal_needs_elevation_locale_key() -> &'static str {
    if cfg!(windows) {
        "errors.terminal-needs-elevation-windows"
    } else {
        "errors.terminal-needs-elevation-unix"
    }
}

/// The client error code of [`TERMINAL_NEEDS_ELEVATION_CLIENT_SLUG`] on this
/// host: its locale key under `errors.`, so `errors.<code>` names the remedy.
pub fn terminal_needs_elevation_client_code() -> &'static str {
    let key = terminal_needs_elevation_locale_key();
    key.strip_prefix("errors.").unwrap_or(key)
}

/// Maximum size of a single wire-format frame (request or response),
/// in bytes. Both client (`nrr-ipc-client`) and server
/// (`nrr-windows-service`) enforce this limit. Frames larger than this
/// are rejected at the transport boundary with a malformed-request error.
///
/// Set to 4 MiB because `rules.list` is one unpaged answer and a full rule
/// book (up to `FREE_MAX_RULES` rows) is larger than 1 MiB at ordinary row
/// sizes; `MutationSubmit` with `MutationKind::PresetImport` and the export
/// responses also ship base64-wrapped file content. The frame is read as it
/// arrives, so the cap reserves nothing for a peer that only sends a header.
///
/// This is the OUTER limit: `nrr_domain::import::IMPORT_FILE_SIZE_LIMIT_BYTES`
/// is derived from a frame budget inside it, backing out the base64 expansion
/// and envelope overhead, so a file the domain accepts always fits a frame and
/// the refusal a user sees comes from the layer that understands what they did.
///
/// Re-exported as `nrr_service_runtime::IPC_MAX_MESSAGE_BYTES` to keep
/// the import path stable for existing callers.
pub const IPC_MAX_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

// ── Operation class ──────────────────────────────────────────────────────────

/// Coarse operation class. Drives:
/// - whether the request bypasses the mutation queue (`ReadSnapshot`,
///   `DiagnosticQuery` are read-only);
/// - whether elevation is required;
/// - whether a confirmation token must be carried (`MutationRequest`,
///   `SafeDisable`, `UserScopedMutation`).
///
/// Declared here, alongside the wire format, because BOTH sides need the same
/// answer and neither may derive its own: the class is what the service's
/// admission checks are made of, so a second opinion is a way past them. See
/// [`canonical_operation_class`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpcOperationClass {
    ReadSnapshot,
    DiagnosticQuery,
    DiagnosticAction,
    MutationRequest,
    ReviewConfirmation,
    SafeDisable,
    /// per-SID user configuration write. Mutating (flows through the mutation
    /// queue, audited before execution) but does **not** require client
    /// elevation — the data is the user's own per-SID configuration, not
    /// service-global policy. Single-step (no two-phase confirmation token).
    UserScopedConfiguration,
    /// per-principal rules/preset mutation. Like [`Self::MutationRequest`] it is
    /// two-phase (a confirmation token from a prior dry-run is mandatory), flows
    /// through the mutation queue, and is audited before execution — but it does
    /// **not** require client elevation. The target principal is the caller's own
    /// SID, never the service-global baseline, so a non-admin GUI session can
    /// commit *its own* rules. Editing the admin baseline still goes through
    /// [`Self::MutationRequest`] (elevation required).
    UserScopedMutation,
    /// Erasing data that belongs to the MACHINE rather than to the caller.
    /// Requires elevation for the plain reason that the caller is deciding for
    /// everyone: traffic totals come from adapter counters, which carry no user
    /// dimension at all, so "clear mine" is not a thing the data supports.
    /// Single-step — there is nothing to dry-run, only something to confirm in
    /// the UI before asking for rights.
    MachineScopedAction,
    /// An administrative change to the configuration shared by all users.
    MachineScopedConfiguration,
}

/// Editing the policy every user falls back to. The one operation where a
/// mistake reaches somebody who never asked for it.
pub const ACTION_EDIT_BASELINE: &str = "netrulerouter.edit-baseline";
/// Turning protection off on purpose. Named apart from editing because an
/// administrator may well allow one and not the other.
pub const ACTION_DISABLE_PROTECTION: &str = "netrulerouter.disable-protection";
/// Wiping data the whole machine shares. Named apart from the three above
/// because it destroys history rather than changing policy, and an
/// administrator may well take a different view of the two.
pub const ACTION_CLEAR_SHARED_DATA: &str = "netrulerouter.clear-shared-data";
/// Changing a setting every user of the machine shares (retention, DoH, the
/// rules lock and the like) through an operation that otherwise needs no
/// rights: its handler refuses the changed value, and the service asks this.
pub const ACTION_CHANGE_MACHINE_SETTINGS: &str = "netrulerouter.change-machine-settings";

/// Every action the service may ask the platform authority about.
pub const AUTHORIZATION_ACTIONS: [&str; 4] = [
    ACTION_EDIT_BASELINE,
    ACTION_DISABLE_PROTECTION,
    ACTION_CLEAR_SHARED_DATA,
    ACTION_CHANGE_MACHINE_SETTINGS,
];

/// The action that lifts a handler's [`NEEDS_ADMINISTRATOR_SLUG`] refusal of
/// `op`.
pub const fn needs_administrator_action(op: IpcOperationName) -> &'static str {
    match op {
        IpcOperationName::PrincipalDataPurge => ACTION_CLEAR_SHARED_DATA,
        // Clearing an alert that adopts other users' rows.
        IpcOperationName::MutationSubmit => ACTION_EDIT_BASELINE,
        // Applying a rule the protection of system programs refuses.
        IpcOperationName::RulesOverrideGrant => ACTION_DISABLE_PROTECTION,
        _ => ACTION_CHANGE_MACHINE_SETTINGS,
    }
}

/// A handler refused a value only an administrator may set. Its `Forbidden`
/// message begins with this slug. Where the service has an authority to ask
/// (Linux) it lifts the refusal itself; elsewhere the client's broker does.
pub const NEEDS_ADMINISTRATOR_SLUG: &str = "needs-administrator";
/// The authority would ask for a password and nobody can be asked: no
/// authentication agent answers for the caller.
pub const ELEVATION_AGENT_MISSING_CLIENT_SLUG: &str = "elevation-agent-missing";
/// No authorization service answered at all.
pub const ELEVATION_UNAVAILABLE_CLIENT_SLUG: &str = "elevation-unavailable";

/// The client error code of a `Forbidden` refusal: the elevation gate's own
/// outcome when `message` begins with one (`<slug>: …`, written from these
/// constants), plain `forbidden` otherwise.
pub fn forbidden_client_code(message: &str) -> &'static str {
    [
        ELEVATION_DECLINED_CLIENT_SLUG,
        ELEVATION_AGENT_MISSING_CLIENT_SLUG,
        ELEVATION_UNAVAILABLE_CLIENT_SLUG,
    ]
    .into_iter()
    .find(|slug| {
        message
            .strip_prefix(slug)
            .is_some_and(|rest| rest.starts_with(':'))
    })
    .unwrap_or(IpcErrorCode::Forbidden.client_slug())
}

/// Operations whose handler refuses some values unless the caller is an
/// administrator, with [`NEEDS_ADMINISTRATOR_SLUG`]: the settings every user
/// shares, erasing every user's data, clearing an alert on others' behalf.
pub const fn handler_may_need_administrator(op: IpcOperationName) -> bool {
    matches!(
        op,
        IpcOperationName::DohResolversSet
            | IpcOperationName::LocalDnsSuffixesSet
            | IpcOperationName::RetentionSettingsSet
            | IpcOperationName::LogRetentionConfigSet
            | IpcOperationName::ApplyFailurePolicySet
            | IpcOperationName::ServiceStabilityConfigSet
            | IpcOperationName::TrafficStatsSet
            | IpcOperationName::PrincipalDataPurge
            | IpcOperationName::MutationSubmit
            | IpcOperationName::RulesOverrideGrant
    )
}

/// Whether answering `op` with some payload may need an administrator: its
/// class does, for some payload, or its handler does for some values. Where
/// the service asks the authority itself, the answer then waits for a person.
pub fn may_ever_need_administrator(op: IpcOperationName) -> bool {
    handler_may_need_administrator(op)
        || fixed_operation_class(op).requires_elevation()
        || matches!(
            op,
            IpcOperationName::RollbackRequest | IpcOperationName::ProductImpactDisableTemporary
        )
}

/// [`may_ever_need_administrator`] for this payload.
pub fn may_need_administrator(op: IpcOperationName, payload: &serde_json::Value) -> bool {
    handler_may_need_administrator(op)
        || canonical_operation_class(op, payload).requires_elevation()
}

/// Whether a `Forbidden` message is a handler's [`NEEDS_ADMINISTRATOR_SLUG`].
pub fn is_needs_administrator(message: &str) -> bool {
    message
        .strip_prefix(NEEDS_ADMINISTRATOR_SLUG)
        .is_some_and(|rest| rest.starts_with(':'))
}

impl IpcOperationClass {
    /// Every class, so a caller that has to reason about all of them (the
    /// polkit action file, an audit of the gates) cannot miss one added later.
    pub const ALL: [Self; 10] = [
        Self::ReadSnapshot,
        Self::DiagnosticQuery,
        Self::DiagnosticAction,
        Self::MutationRequest,
        Self::ReviewConfirmation,
        Self::SafeDisable,
        Self::UserScopedConfiguration,
        Self::UserScopedMutation,
        Self::MachineScopedAction,
        Self::MachineScopedConfiguration,
    ];

    /// Whether this class flows through the single-writer mutation queue.
    /// `false` for read-only and lightweight diagnostic queries.
    pub const fn is_mutating(self) -> bool {
        match self {
            Self::ReadSnapshot | Self::DiagnosticQuery => false,
            Self::DiagnosticAction
            | Self::MutationRequest
            | Self::ReviewConfirmation
            | Self::SafeDisable
            | Self::UserScopedConfiguration
            | Self::UserScopedMutation
            | Self::MachineScopedAction
            | Self::MachineScopedConfiguration => true,
        }
    }

    /// The authorization action an unelevated caller must be granted before
    /// this class is allowed, or `None` when no elevation is needed at all.
    ///
    /// Windows answers the elevation question before the request arrives — the
    /// broker holds the rights. Where the privileged process is the service
    /// itself, the question is asked here instead, and this is the name it is
    /// asked under. Several names rather than one, because an administrator
    /// writing a rule wants to distinguish "may edit the shared baseline" from
    /// "may switch protection off".
    pub const fn authorization_action(self) -> Option<&'static str> {
        match self {
            Self::MutationRequest | Self::ReviewConfirmation => Some(ACTION_EDIT_BASELINE),
            Self::SafeDisable => Some(ACTION_DISABLE_PROTECTION),
            Self::MachineScopedAction => Some(ACTION_CLEAR_SHARED_DATA),
            Self::MachineScopedConfiguration => Some(ACTION_CHANGE_MACHINE_SETTINGS),
            Self::ReadSnapshot
            | Self::DiagnosticQuery
            | Self::DiagnosticAction
            | Self::UserScopedConfiguration
            | Self::UserScopedMutation => None,
        }
    }

    /// Whether the caller's process token must be elevated. Read-only
    /// operations, diagnostic actions that persist nothing (e.g. an on-demand
    /// adapter re-enumeration), and per-SID user configuration writes are safe
    /// for non-admin GUI sessions; everything else requires an elevated client.
    pub const fn requires_elevation(self) -> bool {
        !matches!(
            self,
            Self::ReadSnapshot
                | Self::DiagnosticQuery
                | Self::DiagnosticAction
                | Self::UserScopedConfiguration
                | Self::UserScopedMutation
        )
    }

    /// Whether the request envelope must carry a `confirmation_token` (issued by
    /// an earlier dry-run response). Dangerous classes require explicit two-step
    /// acknowledgement to prevent accidental network-policy mutation from a
    /// stuck GUI.
    pub const fn requires_confirmation_token(self) -> bool {
        matches!(
            self,
            Self::MutationRequest | Self::SafeDisable | Self::UserScopedMutation
        )
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::ReadSnapshot => "read-snapshot",
            Self::DiagnosticQuery => "diagnostic-query",
            Self::DiagnosticAction => "diagnostic-action",
            Self::MutationRequest => "mutation-request",
            Self::ReviewConfirmation => "review-confirmation",
            Self::SafeDisable => "safe-disable",
            Self::UserScopedConfiguration => "user-scoped-configuration",
            Self::UserScopedMutation => "user-scoped-mutation",
            Self::MachineScopedAction => "machine-scoped-action",
            Self::MachineScopedConfiguration => "machine-scoped-configuration",
        }
    }
}

/// The class an operation ACTUALLY has, decided from the operation itself (and,
/// for the two-phase operations, the payload that distinguishes their phases).
///
/// This is what the service admits requests by. The class must never be taken
/// from the envelope the caller sent: the confirmation-token gate, the elevation
/// gate, the pre-execution audit record and the single-writer queue are all
/// selected by it, so a caller that names its own class names its own checks.
/// The envelope still carries a class for readability on the wire, and the
/// service compares the two — a mismatch is a bug in the caller, not a vote.
pub fn canonical_operation_class(
    op: IpcOperationName,
    payload: &serde_json::Value,
) -> IpcOperationClass {
    // Two-phase operations: the dry-run pass is classified read-only so it can
    // MINT the confirmation token the confirm pass is then required to carry.
    if matches!(
        op,
        IpcOperationName::ProductImpactDisableTemporary | IpcOperationName::RollbackRequest
    ) && dry_run_flag(payload)
    {
        return IpcOperationClass::ReadSnapshot;
    }
    // Rolling back is a rule-book write like an edit, and is classed as one:
    // the caller's own chain needs no rights, the shared baseline asks under
    // the same name an edit of it does.
    if matches!(op, IpcOperationName::RollbackRequest) {
        return if names_admin_baseline(payload) {
            IpcOperationClass::MutationRequest
        } else {
            IpcOperationClass::UserScopedMutation
        };
    }
    if matches!(op, IpcOperationName::MutationSubmit) {
        if dry_run_flag(payload) {
            return IpcOperationClass::ReadSnapshot;
        }
        // An admin "set baseline" edit opts out of the per-principal path and
        // confirms as an elevation-gated service-global mutation. The flag only
        // steers the class here; the target principal is always resolved by the
        // service, never carried in the payload.
        if payload
            .get(MUTATION_PAYLOAD_FIELD)
            .is_some_and(names_admin_baseline)
        {
            return IpcOperationClass::MutationRequest;
        }
        // Per-principal rules / preset edits: two-phase but NOT elevation-gated,
        // so a non-admin session can commit its own rules. Everything else stays
        // service-global.
        //
        // Decided on the DESERIALISED variant, never on a hand-typed spelling:
        // the wire names come from `#[serde(rename_all = "kebab-case")]`, so a
        // renamed variant used to compile green here and silently reclassify
        // the operation. A kind that does not deserialise falls through to the
        // stricter class below.
        let kind: Option<crate::ipc_payloads::MutationKind> = payload
            .get(MUTATION_KIND_FIELD)
            .and_then(|v| serde_json::from_value(v.clone()).ok());
        if matches!(
            kind,
            Some(
                crate::ipc_payloads::MutationKind::RulesUpdate
                    | crate::ipc_payloads::MutationKind::PresetImport
                    | crate::ipc_payloads::MutationKind::RulesResetToBaseline
            )
        ) {
            return IpcOperationClass::UserScopedMutation;
        }
        return IpcOperationClass::MutationRequest;
    }
    fixed_operation_class(op)
}

/// Wire field names this classifier reads out of a raw payload.
///
/// Named constants rather than inline literals so the test below can point at
/// the same strings it checks against a serialised `MutationSubmitRequest`.
/// The classifier works on `serde_json::Value` because it runs BEFORE the
/// payload is typed — it decides which gates apply, so it cannot wait for the
/// handler that would parse it.
const DRY_RUN_FIELD: &str = "dry-run";
const MUTATION_KIND_FIELD: &str = "mutation-kind";
const MUTATION_PAYLOAD_FIELD: &str = "payload";
/// Inside the kind-specific payload of `MutationSubmitRequest` (whose schema
/// the wire layer does not own), at the top of `RollbackRequest`.
const ADMIN_BASELINE_FIELD: &str = "admin-baseline";

/// Whether a rule-book write names the shared admin baseline rather than the
/// caller's own rules.
fn names_admin_baseline(value: &serde_json::Value) -> bool {
    value
        .get(ADMIN_BASELINE_FIELD)
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// `dry-run: true` in the envelope payload.
fn dry_run_flag(payload: &serde_json::Value) -> bool {
    payload
        .get(DRY_RUN_FIELD)
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
}

/// The class of every operation whose class does not depend on its payload.
/// Exhaustive on purpose: a new operation does not compile until it is
/// classified, which is the only way this table stays complete.
fn fixed_operation_class(op: IpcOperationName) -> IpcOperationClass {
    match op {
        // ContractNegotiate / ServiceHealthGet / snapshots / status polls /
        // operation-status are all read-only — no mutation, no token.
        IpcOperationName::ContractNegotiate
        | IpcOperationName::ServiceHealthGet
        | IpcOperationName::SnapshotInitialGet
        | IpcOperationName::SnapshotInterfacesGet
        | IpcOperationName::SnapshotDiagnosticsGet
        | IpcOperationName::StatusUpdatesPoll
        | IpcOperationName::OperationStatusGet
        | IpcOperationName::LogsList
        | IpcOperationName::AuditList
        | IpcOperationName::SecurityAlertsList
        | IpcOperationName::RulesList
        | IpcOperationName::MigrationStatusGet
        | IpcOperationName::RetentionSettingsGet
        // Read log/audit retention config.
        | IpcOperationName::LogRetentionConfigGet
        | IpcOperationName::ApplyFailurePolicyGet
        | IpcOperationName::StorageUsageGet
        | IpcOperationName::RoutingPauseGet
        | IpcOperationName::AutostartGet
        // All read-only diagnostics ops.
        | IpcOperationName::ExplainGet
        | IpcOperationName::ServiceStabilityConfigGet
        // Read-only preset export.
        | IpcOperationName::PresetExportGet
        // Read-only settings export.
        | IpcOperationName::SettingsExportFull
        // Read-only paginated cache-entries viewer.
        | IpcOperationName::CacheEntriesList
        // Read-only paginated connection-trace viewer.
        | IpcOperationName::ConnTraceEntriesList
        // The caller's own outage list, from memory.
        | IpcOperationName::ConnTraceOutageBlocksList
        // Read-only attribution + integrity of shipped third-party binaries.
        | IpcOperationName::ThirdPartyComponentsList
        // Read-only two-way merge preview (no mutation queue).
        | IpcOperationName::RulesMergePreview
        // Read the shared DoH resolver baseline list.
        | IpcOperationName::DohResolversGet
        // Read the shared home-network suffix list and the network's offer.
        | IpcOperationName::LocalDnsSuffixesGet
        // Read-only traffic-stats query.
        | IpcOperationName::TrafficStatsGet
        // Read the caller's local-network exemptions and what we discovered.
        | IpcOperationName::LocalNetworksGet
        // Read the caller's pending companion-domain suggestions.
        | IpcOperationName::AutoRuleCandidatesList
        // Read the caller's declined companion-domain suggestions.
        | IpcOperationName::AutoRuleDismissedList
        // Read the caller's check verdicts.
        | IpcOperationName::VerifyVerdictsList
        // Where one program connected, from the in-memory trace.
        | IpcOperationName::VpnGatewayCandidatesList
        // The caller's own recent rule changes, from stored revisions.
        | IpcOperationName::RulesRecentChangesList
        // The caller's own connection history.
        | IpcOperationName::ConnHistoryList
        | IpcOperationName::BrowserPolicyGet
        | IpcOperationName::ManagedPolicyStatusGet
        | IpcOperationName::ManagedPolicyRequestsList
        | IpcOperationName::IpInsightConsentGet => IpcOperationClass::ReadSnapshot,
        // StatusUpdatesSubscribe sets up a long-lived push channel —
        // classified as DiagnosticQuery (no mutation queue, no elevation).
        IpcOperationName::StatusUpdatesSubscribe => IpcOperationClass::DiagnosticQuery,
        // Privileged mutations: enter the mutation queue, require token.
        IpcOperationName::MutationSubmit => IpcOperationClass::MutationRequest,
        // Re-enumerating adapters (and, when the user asks for it, probing each
        // adapter's external address) changes nothing persisted, so it must not
        // enter the single-writer mutation queue: a heavy policy apply in the
        // queue can hold the refresh past its own call deadline, and the user
        // sees a timeout instead of addresses. DiagnosticQuery dispatches
        // immediately and still requires no elevation.
        IpcOperationName::InterfacesRefreshRequest => IpcOperationClass::DiagnosticQuery,
        IpcOperationName::DnsCompatibilityRecheck => IpcOperationClass::DiagnosticAction,
        IpcOperationName::DnsObservationStart => IpcOperationClass::DiagnosticAction,
        IpcOperationName::DnsObservationGet | IpcOperationName::CtlSecuritySummary | IpcOperationName::CtlSecurityAlertsList | IpcOperationName::CtlSecurityAckPreview | IpcOperationName::CtlDiagnosticEventsList | IpcOperationName::CtlConnectionPreview | IpcOperationName::CtlRulesPreview | IpcOperationName::CtlConnectionPropose => IpcOperationClass::ReadSnapshot,
        // The baseline form; the payload branch above picks between the two.
        IpcOperationName::RollbackRequest => IpcOperationClass::MutationRequest,
        IpcOperationName::ProductImpactDisableTemporary => IpcOperationClass::SafeDisable,
        // Per-SID user configuration writes go through the mutation queue
        // (single-writer invariant) but do not require client elevation.
        // Slug differs from `mutation-request` so handlers can distinguish.
        IpcOperationName::BrowserPolicySecondarySet
        | IpcOperationName::IpInsightConsentSet
        | IpcOperationName::IpInsightConsentPrepare
        | IpcOperationName::RoutePolicyUpdate
        // Link-provider app set: same per-SID user-scoped write pattern as
        // RoutePolicyUpdate.
        | IpcOperationName::RouteLinkProviderSet
        | IpcOperationName::MigrationMarkComplete
        | IpcOperationName::RoutingPauseToggle => IpcOperationClass::UserScopedConfiguration,
        IpcOperationName::CtlRulesConfirm | IpcOperationName::CtlConnectionConfirm | IpcOperationName::CtlSecurityAckConfirm => IpcOperationClass::UserScopedMutation,
        // Service-global mutations admin-gated upstream. Service stability
        // config shares the same envelope class as other service-global
        // settings writes.
        IpcOperationName::RetentionSettingsSet
        | IpcOperationName::ApplyFailurePolicySet
        // Log/audit retention write, service-global settings class.
        | IpcOperationName::LogRetentionConfigSet
        | IpcOperationName::ServiceStabilityConfigSet => IpcOperationClass::UserScopedConfiguration,
        // The export writes a FILE, and at `redaction-level: diagnostics` that
        // file holds unredacted hostnames, addresses and an audit summary: no
        // elevation, no token, but a record that it happened.
        IpcOperationName::DiagnosticsExportArchive => IpcOperationClass::DiagnosticAction,
        // The logs are every user's and the service's, and the name cache is
        // the whole machine's: wiping either decides for everyone, as wiping
        // the traffic ledger does.
        IpcOperationName::LogsClear | IpcOperationName::CacheClear => {
            IpcOperationClass::MachineScopedAction
        }
        // DoH resolver baseline replace. Machine-wide config write kept at the
        // settings class. NOTE: `requires_service_mutation_privilege` in the
        // catalog is a declaration, not a gate — nothing reads it at runtime, so
        // it must not be cited as one.
        IpcOperationName::DohResolversSet => IpcOperationClass::UserScopedConfiguration,
        // The home-network suffix list: the same machine-wide replace, gated by
        // value in its handler.
        IpcOperationName::LocalDnsSuffixesSet => IpcOperationClass::UserScopedConfiguration,
        // Opt-in browser-history seed; a GUI-only maintenance command like
        // CacheClear.
        IpcOperationName::SeedFromBrowserHistory => IpcOperationClass::UserScopedConfiguration,
        // Service-global traffic-stats settings write / reset (admin-gated in
        // the catalog); same envelope class as other settings writes.
        // Traffic-stats settings write. Machine-global, but a settings write, not
        // a wipe — it stays where the other settings writes are.
        IpcOperationName::TrafficStatsSet => IpcOperationClass::UserScopedConfiguration,
        // Wiping the traffic ledger. The numbers come from adapter counters and
        // carry no user dimension, so this erases everyone's history — and the
        // caller must hold the rights to decide that for everyone.
        IpcOperationName::TrafficStatsClear => IpcOperationClass::MachineScopedAction,
        // Joining one connection's history to another rewrites how the same
        // machine-wide ledger reads for everyone, so it travels beside the wipe
        // rather than beside a per-user preference. A REFUSAL is stored too and
        // takes the same route — it is the same decision, answered the other way.
        IpcOperationName::TrafficHistoryMergeSet => IpcOperationClass::MachineScopedAction,
        // Probing the caller's own suggestions writes evidence about them, not
        // policy — but it is still a per-SID action the service performs on the
        // caller's behalf, so it travels the same envelope as their other
        // configuration commands.
        IpcOperationName::AutoRuleCandidatesProbe => IpcOperationClass::UserScopedConfiguration,
        IpcOperationName::AutoRuleDiscoveryFeedback => IpcOperationClass::UserScopedConfiguration,
        IpcOperationName::ManagedPolicyRequestsSubmit
        | IpcOperationName::ManagedPolicyRequestsApprove
        | IpcOperationName::ManagedPolicyRequestsReject => IpcOperationClass::UserScopedConfiguration,
        IpcOperationName::ManagedPolicyChange => IpcOperationClass::MachineScopedConfiguration,
        // Marking a site as refusing main-link addresses records the caller's
        // own observation about their own site: per-SID configuration.
        IpcOperationName::RefusingAnchorSet => IpcOperationClass::UserScopedConfiguration,
        // The caller's own local-network exemptions: per-SID configuration,
        // same envelope class as the other route-policy writes.
        IpcOperationName::LocalNetworksSet => IpcOperationClass::UserScopedConfiguration,
        // Accepting a companion-domain suggestion writes the caller's OWN
        // rules and refusing one writes their own refusal record. Both are
        // per-SID user configuration: they enter the single-writer mutation
        // queue but require no elevation.
        IpcOperationName::AutoRuleCandidatesAccept
        | IpcOperationName::AutoRuleCandidatesDismiss => IpcOperationClass::UserScopedConfiguration,
        // Accepting a check verdict rewrites the caller's OWN rules; dismissing
        // one marks their own in-memory verdict. Per-SID, no elevation.
        IpcOperationName::VerifyVerdictsAccept | IpcOperationName::VerifyVerdictsDismiss => {
            IpcOperationClass::UserScopedConfiguration
        }
        // Restoring a declined suggestion writes the caller's own refusal
        // record (a delete), and erasing one drops their own pending/refusal
        // rows — same per-SID user-configuration class.
        IpcOperationName::AutoRuleDismissedRestore
        | IpcOperationName::AutoRuleCandidatesForget => IpcOperationClass::UserScopedConfiguration,
        // Read the caller's own block-notice mutes, and the notices raised
        // for them while nothing was listening.
        IpcOperationName::BlockNoticeMutesList
        | IpcOperationName::BlockNoticeJournalList => IpcOperationClass::ReadSnapshot,
        // Acknowledging shown notices deletes the caller's OWN backlog rows.
        IpcOperationName::BlockNoticeJournalAck => IpcOperationClass::UserScopedConfiguration,
        // Setting/removing/clearing a mute writes the caller's OWN durable
        // mute row(s) — per-SID user configuration, no elevation, same shape
        // as the companion-domain refusal writes above.
        IpcOperationName::BlockNoticeMutesSet
        | IpcOperationName::BlockNoticeMutesRemove
        | IpcOperationName::BlockNoticeMutesClear => IpcOperationClass::UserScopedConfiguration,
        // Turning a block notice into a rule writes the caller's OWN rules
        // through the same authoring path AutoRuleCandidatesAccept uses —
        // same per-SID user-configuration class.
        IpcOperationName::BlockNoticeRouteToSecondary => IpcOperationClass::UserScopedConfiguration,
        // Full reset purges the caller's OWN state — per-SID user configuration,
        // no elevation, same class as BlockNoticeMutesClear. NOT only auxiliary
        // state: with `include-rules-history` it also drops the caller's
        // revisions, active pointer and unconsumed mutation tokens. That is
        // audited (the class is mutating) and GUI-only, but it carries no
        // dry-run token, while editing a SINGLE rule does. Elevation is the
        // wrong gate to add here: an elevated relay runs under the ADMIN's
        // identity, so a standard user's reset would purge the wrong principal.
        // The gate this wants is a confirmation token, which needs the reset
        // flow to dry-run first.
        IpcOperationName::PrincipalDataPurge => IpcOperationClass::UserScopedConfiguration,
        // A count of other principals, no identities and no writes.
        IpcOperationName::PrincipalDataCount => IpcOperationClass::ReadSnapshot,
        // Erasing or switching off the caller's OWN connection history:
        // per-SID configuration, no elevation, audited like the mute writes.
        IpcOperationName::ConnHistoryClear | IpcOperationName::ConnHistorySettingsSet => {
            IpcOperationClass::UserScopedConfiguration
        }
        // Connections made on the caller's behalf: audited like the suggestion
        // probe, which is the same kind of act. The reply comes at once, so
        // the mutation slot is held only while the check is handed over.
        IpcOperationName::SiteCheckRun | IpcOperationName::SiteCheckRunOnly => {
            IpcOperationClass::UserScopedConfiguration
        }
        IpcOperationName::SiteCheckResultGet => IpcOperationClass::ReadSnapshot,
        // Lists the caller's own folder within one rule's bounds; changes nothing.
        IpcOperationName::RulesAppPathCoverageGet => IpcOperationClass::ReadSnapshot,
        // What a confirmation would let a protected rule take: reads only.
        IpcOperationName::RulesOverridePreview => IpcOperationClass::ReadSnapshot,
        // The caller's OWN confirmation, granted or taken back: per-SID,
        // audited. A grant that reaches past the caller is refused by its
        // handler until an administrator answers, and the confirmation it
        // spends names its owner, so an elevated relay under another
        // identity still grants for the person who asked.
        IpcOperationName::RulesOverrideGrant | IpcOperationName::RulesOverrideRevoke => {
            IpcOperationClass::UserScopedConfiguration
        }
        // The caller's own gateways: per-SID, audited, no elevation.
        IpcOperationName::RouteVpnGatewaysSet => IpcOperationClass::UserScopedConfiguration,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcEndpointAccessClass {
    ReadOnly,
    PrivilegedMutation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallerIdentityCheck {
    ProcessTokenUserSid,
    SessionIdMatch,
    IntegrityLevelPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcAclPrincipal {
    LocalSystem,
    BuiltinAdministrators,
    InteractiveUserSession,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpcAclPolicy {
    pub allowed_principals: &'static [IpcAclPrincipal],
    pub deny_network_logon: bool,
    pub restrict_to_local_machine: bool,
}

const ACL_ALLOWED_PRINCIPALS: [IpcAclPrincipal; 3] = [
    IpcAclPrincipal::LocalSystem,
    IpcAclPrincipal::BuiltinAdministrators,
    IpcAclPrincipal::InteractiveUserSession,
];

pub const IPC_ACL_POLICY: IpcAclPolicy = IpcAclPolicy {
    allowed_principals: &ACL_ALLOWED_PRINCIPALS,
    deny_network_logon: true,
    restrict_to_local_machine: true,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpcCallerIdentityPolicy {
    pub checks: &'static [CallerIdentityCheck],
    pub require_interactive_user_session_for_mutations: bool,
}

const CALLER_IDENTITY_CHECKS: [CallerIdentityCheck; 3] = [
    CallerIdentityCheck::ProcessTokenUserSid,
    CallerIdentityCheck::SessionIdMatch,
    CallerIdentityCheck::IntegrityLevelPolicy,
];

pub const IPC_CALLER_IDENTITY_POLICY: IpcCallerIdentityPolicy = IpcCallerIdentityPolicy {
    checks: &CALLER_IDENTITY_CHECKS,
    require_interactive_user_session_for_mutations: true,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcEndpointName {
    ServiceReadOnly,
    ServiceMutating,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpcEndpointSecuritySpec {
    pub endpoint: IpcEndpointName,
    pub access_class: IpcEndpointAccessClass,
    pub requires_caller_identity_verification: bool,
}

const IPC_ENDPOINT_SECURITY_SPECS: [IpcEndpointSecuritySpec; 2] = [
    IpcEndpointSecuritySpec {
        endpoint: IpcEndpointName::ServiceReadOnly,
        access_class: IpcEndpointAccessClass::ReadOnly,
        requires_caller_identity_verification: true,
    },
    IpcEndpointSecuritySpec {
        endpoint: IpcEndpointName::ServiceMutating,
        access_class: IpcEndpointAccessClass::PrivilegedMutation,
        requires_caller_identity_verification: true,
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcFailureMode {
    ServiceUnavailable,
    PermissionDenied,
    IncompatibleContractVersion,
    Timeout,
    StaleSession,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum IpcDegradationBehavior {
    FailFast,
    RetryWithBackoff,
    RequireReauthAndRetry,
    RefreshSessionAndReplayReadOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpcFailurePolicyRule {
    pub mode: IpcFailureMode,
    pub behavior: IpcDegradationBehavior,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpcFailureAndDegradationPolicy {
    pub rules: &'static [IpcFailurePolicyRule],
}

const IPC_FAILURE_POLICY_RULES: [IpcFailurePolicyRule; 5] = [
    IpcFailurePolicyRule {
        mode: IpcFailureMode::ServiceUnavailable,
        behavior: IpcDegradationBehavior::RetryWithBackoff,
    },
    IpcFailurePolicyRule {
        mode: IpcFailureMode::PermissionDenied,
        behavior: IpcDegradationBehavior::RequireReauthAndRetry,
    },
    IpcFailurePolicyRule {
        mode: IpcFailureMode::IncompatibleContractVersion,
        behavior: IpcDegradationBehavior::FailFast,
    },
    IpcFailurePolicyRule {
        mode: IpcFailureMode::Timeout,
        behavior: IpcDegradationBehavior::RetryWithBackoff,
    },
    IpcFailurePolicyRule {
        mode: IpcFailureMode::StaleSession,
        behavior: IpcDegradationBehavior::RefreshSessionAndReplayReadOnly,
    },
];

pub const IPC_FAILURE_AND_DEGRADATION_POLICY: IpcFailureAndDegradationPolicy =
    IpcFailureAndDegradationPolicy {
        rules: &IPC_FAILURE_POLICY_RULES,
    };

pub fn ipc_endpoint_security_specs() -> &'static [IpcEndpointSecuritySpec] {
    &IPC_ENDPOINT_SECURITY_SPECS
}

#[cfg(test)]
#[allow(clippy::assertions_on_constants)]
mod tests {
    use super::{
        fixed_operation_class, ipc_endpoint_security_specs, IpcAclPrincipal,
        IpcDegradationBehavior, IpcEndpointAccessClass, IpcEndpointName, IpcErrorCode,
        IpcFailureMode, IpcOperationClass, IpcTransportKind, ACTION_CLEAR_SHARED_DATA,
        ACTION_DISABLE_PROTECTION, ACTION_EDIT_BASELINE, IPC_ACL_POLICY,
        IPC_CALLER_IDENTITY_POLICY, IPC_FAILURE_AND_DEGRADATION_POLICY, IPC_TRANSPORT_KIND,
        SERVICE_ENDPOINT_ADDRESS,
    };
    use crate::ipc::IpcOperationName;

    #[test]
    fn transport_kind_matches_the_host_os_mechanism() {
        // The mechanism is selected per-OS at compile time: named pipes on
        // Windows, AF_UNIX everywhere else.
        #[cfg(windows)]
        assert_eq!(IPC_TRANSPORT_KIND, IpcTransportKind::WindowsNamedPipes);
        #[cfg(unix)]
        assert_eq!(IPC_TRANSPORT_KIND, IpcTransportKind::UnixDomainSocket);
    }

    #[test]
    fn transport_kind_slugs_are_stable_and_distinct() {
        assert_eq!(
            IpcTransportKind::WindowsNamedPipes.slug(),
            "windows-named-pipes"
        );
        assert_eq!(
            IpcTransportKind::UnixDomainSocket.slug(),
            "unix-domain-socket"
        );
        assert_ne!(
            IpcTransportKind::WindowsNamedPipes.slug(),
            IpcTransportKind::UnixDomainSocket.slug()
        );
    }

    #[test]
    fn service_endpoint_address_is_platform_shaped_and_versioned() {
        #[cfg(windows)]
        {
            assert!(SERVICE_ENDPOINT_ADDRESS.starts_with(r"\\.\pipe\"));
            assert!(SERVICE_ENDPOINT_ADDRESS.ends_with("service-v1"));
        }
        #[cfg(unix)]
        {
            assert!(SERVICE_ENDPOINT_ADDRESS.starts_with('/'));
            assert!(SERVICE_ENDPOINT_ADDRESS.ends_with("service-v1.sock"));
        }
    }

    #[test]
    fn acl_and_caller_identity_policies_are_explicit() {
        assert!(IPC_ACL_POLICY
            .allowed_principals
            .contains(&IpcAclPrincipal::InteractiveUserSession));
        assert!(IPC_ACL_POLICY.deny_network_logon);
        assert!(IPC_ACL_POLICY.restrict_to_local_machine);
        assert!(IPC_CALLER_IDENTITY_POLICY.checks.len() >= 2);
        assert!(IPC_CALLER_IDENTITY_POLICY.require_interactive_user_session_for_mutations);
    }

    #[test]
    fn endpoint_security_split_is_read_only_vs_privileged_mutation() {
        let specs = ipc_endpoint_security_specs();
        assert!(specs.iter().any(|item| {
            item.endpoint == IpcEndpointName::ServiceReadOnly
                && item.access_class == IpcEndpointAccessClass::ReadOnly
        }));
        assert!(specs.iter().any(|item| {
            item.endpoint == IpcEndpointName::ServiceMutating
                && item.access_class == IpcEndpointAccessClass::PrivilegedMutation
        }));
    }

    #[test]
    fn failure_policy_covers_required_unavailable_permission_version_timeout_and_session_cases() {
        let rules = IPC_FAILURE_AND_DEGRADATION_POLICY.rules;
        assert!(rules
            .iter()
            .any(|rule| rule.mode == IpcFailureMode::ServiceUnavailable));
        assert!(rules
            .iter()
            .any(|rule| rule.mode == IpcFailureMode::PermissionDenied));
        assert!(rules
            .iter()
            .any(|rule| rule.mode == IpcFailureMode::IncompatibleContractVersion));
        assert!(rules
            .iter()
            .any(|rule| rule.mode == IpcFailureMode::Timeout));
        assert!(rules
            .iter()
            .any(|rule| rule.mode == IpcFailureMode::StaleSession));
        assert!(rules.iter().any(|rule| {
            rule.mode == IpcFailureMode::IncompatibleContractVersion
                && rule.behavior == IpcDegradationBehavior::FailFast
        }));
    }

    /// The administrative rules lock needs its own code, not a shade of
    /// `Forbidden`: a client has to tell "you may never edit rules here" apart
    /// from "that particular action was refused" to put the section into a
    /// permanent read-only state instead of showing a transient error.
    #[test]
    fn rules_locked_is_a_distinct_wire_code() {
        assert_eq!(
            serde_json::to_string(&IpcErrorCode::RulesLocked).expect("serialise"),
            "\"rules_locked\""
        );
        let back: IpcErrorCode = serde_json::from_str("\"rules_locked\"").expect("deserialise");
        assert_eq!(back, IpcErrorCode::RulesLocked);
        assert_ne!(IpcErrorCode::RulesLocked, IpcErrorCode::Forbidden);
    }

    /// The authority's outcome reaches a client as its own code; any other
    /// `Forbidden`, a handler's own needs-administrator included, stays
    /// `forbidden` so a Windows client still retries it through its broker.
    #[test]
    fn a_forbidden_refusal_names_the_elevation_outcome_only_when_it_is_one() {
        for slug in [
            super::ELEVATION_DECLINED_CLIENT_SLUG,
            super::ELEVATION_AGENT_MISSING_CLIENT_SLUG,
            super::ELEVATION_UNAVAILABLE_CLIENT_SLUG,
        ] {
            assert_eq!(super::forbidden_client_code(&format!("{slug}: why")), slug);
            assert_eq!(
                super::forbidden_client_code(&format!("{slug}x: why")),
                "forbidden"
            );
        }
        for op in IpcOperationName::ALL {
            let payload = serde_json::json!({ "admin-baseline": true, "payload": { "admin-baseline": true } });
            if super::may_need_administrator(op, &payload) {
                assert!(super::may_ever_need_administrator(op), "{}", op.slug());
            }
        }
        let needs = format!("{}: retention", super::NEEDS_ADMINISTRATOR_SLUG);
        assert_eq!(super::forbidden_client_code(&needs), "forbidden");
        assert!(super::is_needs_administrator(&needs));
        assert!(!super::is_needs_administrator("clients may not invoke it"));
    }

    /// The alert gate is not a `Forbidden`: a client that read it as one would
    /// retry through elevation, which cannot lift it.
    #[test]
    fn the_security_alert_gate_is_a_distinct_wire_code() {
        let wire = "\"security_alert_unacknowledged\"";
        assert_eq!(
            serde_json::to_string(&IpcErrorCode::SecurityAlertUnacknowledged).expect("serialise"),
            wire
        );
        let back: IpcErrorCode = serde_json::from_str(wire).expect("deserialise");
        assert_eq!(back, IpcErrorCode::SecurityAlertUnacknowledged);
        assert_eq!(
            super::SECURITY_ALERT_UNACKNOWLEDGED_CLIENT_SLUG,
            wire.trim_matches('"').replace('_', "-")
        );
    }

    #[test]
    fn confirmation_token_failures_have_their_own_wire_codes() {
        for (code, wire) in [
            (
                IpcErrorCode::ConfirmationExpired,
                "\"confirmation_expired\"",
            ),
            (
                IpcErrorCode::ConfirmationUnknown,
                "\"confirmation_unknown\"",
            ),
        ] {
            assert_eq!(serde_json::to_string(&code).expect("serialise"), wire);
            let back: IpcErrorCode = serde_json::from_str(wire).expect("deserialise");
            assert_eq!(back, code);
        }
    }

    /// The action names are the product's, so they must be derived from its
    /// unix spelling rather than typed independently. The test pins the SHAPE:
    /// a rename reaches them, a typo does not survive.
    #[test]
    fn authorization_actions_are_named_after_the_product() {
        for action in [
            ACTION_EDIT_BASELINE,
            ACTION_DISABLE_PROTECTION,
            ACTION_CLEAR_SHARED_DATA,
        ] {
            assert!(
                action.starts_with(crate::product_identity::PRODUCT_NAME_UNIX),
                "{action} does not carry the product's own name",
            );
            assert!(action.len() > crate::product_identity::PRODUCT_NAME_UNIX.len() + 1);
        }
    }

    /// A class no operation has is a gate nobody passes through: its rules read
    /// as policy while enforcing nothing, and the next reader has to grep the
    /// whole catalog to find that out. Payload-dependent classes are excluded —
    /// they are reached through [`canonical_operation_class`]'s dry-run branch,
    /// which this table cannot see.
    #[test]
    fn every_fixed_class_is_claimed_by_at_least_one_operation() {
        for class in [
            IpcOperationClass::ReadSnapshot,
            IpcOperationClass::DiagnosticQuery,
            IpcOperationClass::DiagnosticAction,
            IpcOperationClass::SafeDisable,
            IpcOperationClass::UserScopedConfiguration,
            IpcOperationClass::MachineScopedAction,
            IpcOperationClass::MachineScopedConfiguration,
        ] {
            assert!(
                IpcOperationName::ALL
                    .iter()
                    .any(|op| fixed_operation_class(*op) == class),
                "{class:?} is declared but no operation has it",
            );
        }
    }

    /// Wiping the traffic ledger erases what the whole machine did, because the
    /// numbers come from adapter counters and carry no user dimension — there is
    /// no "clear only mine" for this data to give. So it asks for rights, and it
    /// asks under its own name: an administrator may allow erasing shared
    /// history while still refusing to let policy be edited.
    #[test]
    fn clearing_the_shared_traffic_ledger_needs_rights_of_its_own() {
        let class = fixed_operation_class(IpcOperationName::TrafficStatsClear);
        assert_eq!(class, IpcOperationClass::MachineScopedAction);
        assert!(class.requires_elevation());
        assert_eq!(class.authorization_action(), Some(ACTION_CLEAR_SHARED_DATA));
        assert!(class.is_mutating(), "the wipe is audited before it happens");
        assert!(
            !class.requires_confirmation_token(),
            "there is nothing to dry-run — the UI confirms, then rights are asked for"
        );
        // Writing the settings is not wiping the history, and must not inherit
        // the prompt.
        assert!(
            !fixed_operation_class(IpcOperationName::TrafficStatsSet).requires_elevation(),
            "a settings write is not a data wipe"
        );
    }

    /// Every class that needs elevation must be askable about; a class that
    /// needs none must not invent a prompt. Without this pairing a new class
    /// would silently become either unaskable or gratuitously interactive.
    #[test]
    fn every_elevated_class_has_an_action_and_no_other_does() {
        for class in IpcOperationClass::ALL {
            assert_eq!(
                class.requires_elevation(),
                class.authorization_action().is_some(),
                "{class:?}: elevation and an authorization action must agree",
            );
        }
    }
    /// The classifier reads a RAW payload, so it names wire fields by hand.
    /// This is the other end of that: the names must be the ones serde
    /// actually emits for `MutationSubmitRequest`, or every gate the class
    /// selects is chosen from fields that are never there.
    #[test]
    fn the_wire_fields_the_classifier_reads_exist_on_the_request() {
        let request = crate::ipc_payloads::MutationSubmitRequest {
            mutation_kind: crate::ipc_payloads::MutationKind::RulesUpdate,
            payload: serde_json::json!({}),
            dry_run: true,
        };
        let value = serde_json::to_value(&request).expect("request serialises");
        let object = value.as_object().expect("request is an object");
        for field in [
            super::DRY_RUN_FIELD,
            super::MUTATION_KIND_FIELD,
            super::MUTATION_PAYLOAD_FIELD,
        ] {
            assert!(
                object.contains_key(field),
                "`{field}` is not a field of a serialised MutationSubmitRequest; keys are {:?}",
                object.keys().collect::<Vec<_>>()
            );
        }
    }

    /// Every kind that must classify as user-scoped, addressed by its wire
    /// spelling rather than its variant — the direction a peer sends.
    #[test]
    fn per_principal_kinds_classify_as_user_scoped_by_their_wire_spelling() {
        use crate::ipc_payloads::MutationKind;
        for kind in [
            MutationKind::RulesUpdate,
            MutationKind::PresetImport,
            MutationKind::RulesResetToBaseline,
        ] {
            let payload = serde_json::json!({
                "mutation-kind": serde_json::to_value(kind).expect("kind serialises"),
                "payload": {},
                "dry-run": false,
            });
            assert_eq!(
                super::canonical_operation_class(IpcOperationName::MutationSubmit, &payload),
                IpcOperationClass::UserScopedMutation,
                "{kind:?}"
            );
        }
        // Positive control on the other direction: a kind outside the list, and
        // an unparsable one, both land on the stricter class. A chain restart
        // is one of them: only an administrator confirms it.
        for payload in [
            serde_json::json!({"mutation-kind": "route-bindings-update", "payload": {}}),
            serde_json::json!({"mutation-kind": "audit-chain-restart", "payload": {}}),
            serde_json::json!({"mutation-kind": "no-such-kind", "payload": {}}),
            serde_json::json!({"payload": {}}),
        ] {
            assert_eq!(
                super::canonical_operation_class(IpcOperationName::MutationSubmit, &payload),
                IpcOperationClass::MutationRequest,
                "{payload}"
            );
        }
    }
    /// The dry-run of a recovery operation is what mints its token, so it must
    /// not need one; the real pass keeps its gated class.
    #[test]
    fn recovery_dry_runs_are_reads_and_the_real_passes_stay_gated() {
        let rollback = IpcOperationName::RollbackRequest;
        let safe_disable = IpcOperationName::ProductImpactDisableTemporary;
        for op in [rollback, safe_disable] {
            for dry in [
                serde_json::json!({"dry-run": true}),
                serde_json::json!({"dry-run": true, "admin-baseline": true}),
            ] {
                assert_eq!(
                    super::canonical_operation_class(op, &dry),
                    IpcOperationClass::ReadSnapshot,
                    "{op:?} {dry}"
                );
            }
        }
        for payload in [
            serde_json::json!({}),
            serde_json::json!({"dry-run": false}),
            serde_json::Value::Null,
        ] {
            assert_eq!(
                super::canonical_operation_class(safe_disable, &payload),
                IpcOperationClass::SafeDisable
            );
            // The caller's own chain: a token, no elevation.
            assert_eq!(
                super::canonical_operation_class(rollback, &payload),
                IpcOperationClass::UserScopedMutation
            );
        }
        // The shared baseline stays behind elevation, asked under the same
        // name as an edit of it: undoing an edit is an edit.
        let baseline = serde_json::json!({"dry-run": false, "admin-baseline": true});
        let class = super::canonical_operation_class(rollback, &baseline);
        assert_eq!(class, IpcOperationClass::MutationRequest);
        assert!(class.requires_elevation());
        assert_eq!(class.authorization_action(), Some(ACTION_EDIT_BASELINE));
        let edit = serde_json::json!({
            "mutation-kind": "rules-update",
            "payload": {"admin-baseline": true},
        });
        assert_eq!(
            super::canonical_operation_class(IpcOperationName::MutationSubmit, &edit),
            class
        );
        for class in [
            IpcOperationClass::SafeDisable,
            IpcOperationClass::UserScopedMutation,
            IpcOperationClass::MutationRequest,
        ] {
            assert!(class.requires_confirmation_token(), "{class:?}");
        }
        let request = crate::ipc_payloads::RollbackRequest {
            target_revision_id: None,
            dry_run: true,
            admin_baseline: true,
        };
        let wire = serde_json::to_value(&request).expect("request serialises");
        assert_eq!(wire[super::DRY_RUN_FIELD], true);
        assert_eq!(wire[super::ADMIN_BASELINE_FIELD], true);
    }

    /// The endpoint address carries the product name. Both are declared in this
    /// crate, and nothing outside it can notice when they part company.
    #[test]
    fn the_endpoint_address_is_built_from_the_product_identity() {
        use crate::product_identity::{PRODUCT_NAME, PRODUCT_NAME_UNIX};

        #[cfg(windows)]
        {
            let expected = format!(r"\\.\pipe\{PRODUCT_NAME}\service-v1");
            assert_eq!(super::SERVICE_ENDPOINT_ADDRESS, expected);
        }
        #[cfg(unix)]
        {
            let expected = format!("/run/{PRODUCT_NAME_UNIX}/service-v1.sock");
            assert_eq!(super::SERVICE_ENDPOINT_ADDRESS, expected);
        }
        // Referenced on both platforms so neither name goes unused.
        assert!(!PRODUCT_NAME.is_empty() && !PRODUCT_NAME_UNIX.is_empty());
    }
}
