// The operation catalogue: what each operation is, who may call it, and
// whether it writes machine-wide state.

use super::{IpcClientProfile, IpcExecutionModel, IpcInteractionClass, IpcOperationName};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IpcOperationSpec {
    pub name: IpcOperationName,
    pub class: IpcInteractionClass,
    pub execution: IpcExecutionModel,
    /// Which client surfaces may invoke this operation at all. Enforced by the
    /// dispatcher next to the class check — it used to be a note nobody read,
    /// so "GUI only" on two dozen operations meant nothing and the tray could
    /// call every one of them.
    pub allowed_clients: &'static [IpcClientProfile],
    /// Declares that this operation writes state the whole service shares, so
    /// some gate must stand in front of it.
    ///
    /// It is a DECLARATION, not the gate: nothing reads this field at runtime.
    /// Two mechanisms do the actual refusing — the envelope class
    /// (`IpcOperationClass::requires_elevation`), and a by-value check inside the
    /// handler (`machine_scoped_write_allowed`, which lets an unelevated caller
    /// save an unchanged row and demands rights only for a real change).
    /// A cross-crate acceptance test binds the declaration to one of the two,
    /// so a carrier with no gate fails the build instead of shipping. Do not
    /// cite this field as the gate itself.
    pub requires_service_mutation_privilege: bool,
}

/// The window and the terminal: the two surfaces that edit policy. The
/// terminal is the window without the desktop shell, so it shares every
/// window-only operation.
const CLIENTS_GUI_AND_TUI: [IpcClientProfile; 2] =
    [IpcClientProfile::GuiInteractive, IpcClientProfile::Tui];
const CLIENTS_BROWSER_POLICY_READ: [IpcClientProfile; 3] = [
    IpcClientProfile::GuiInteractive,
    IpcClientProfile::Tui,
    IpcClientProfile::BrowserNative,
];
/// Negotiation is available even to the reserved browser profile. This is not
/// an authorization check: peers must still be admitted by the OS transport.
const CLIENTS_HANDSHAKE: [IpcClientProfile; IpcClientProfile::ALL.len()] = IpcClientProfile::ALL;
/// Existing application surfaces, including the diagnostic console. A new
/// profile must never inherit these read operations merely by joining ALL.
const CLIENTS_ALL: [IpcClientProfile; 4] = [
    IpcClientProfile::GuiInteractive,
    IpcClientProfile::TrayLightweight,
    IpcClientProfile::AdminConsole,
    IpcClientProfile::Tui,
];
/// The desktop shell only. The terminal is left out of what exists for the
/// desktop session itself: autostart of the tray at logon, and the migration
/// of the window's own local preferences, which a terminal has none of and
/// must never mark as done for it.
const CLIENTS_GUI_AND_TRAY: [IpcClientProfile; 2] = [
    IpcClientProfile::GuiInteractive,
    IpcClientProfile::TrayLightweight,
];
/// Every surface but the console.
const CLIENTS_POLICY_SURFACES: [IpcClientProfile; 3] = [
    IpcClientProfile::GuiInteractive,
    IpcClientProfile::TrayLightweight,
    IpcClientProfile::Tui,
];
const CLIENTS_POLICY_OBSERVATION: [IpcClientProfile; 7] = [
    IpcClientProfile::GuiInteractive,
    IpcClientProfile::TrayLightweight,
    IpcClientProfile::Tui,
    IpcClientProfile::CtlReadOnly,
    IpcClientProfile::CtlRulesWriter,
    IpcClientProfile::CtlConnectionWriter,
    IpcClientProfile::CtlAutomation,
];

const IPC_OPERATION_CATALOG: [IpcOperationSpec; 112] = [
    IpcOperationSpec {
        name: IpcOperationName::ManagedPolicyStatusGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ManagedPolicyChange,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::ManagedPolicyRequestsList,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ManagedPolicyRequestsSubmit,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ManagedPolicyRequestsReject,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ManagedPolicyRequestsApprove,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::IpInsightConsentPrepare,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::IpInsightConsentGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::IpInsightConsentSet,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::BrowserPolicySecondarySet,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::BrowserPolicyGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_BROWSER_POLICY_READ,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::AutoRuleDiscoveryFeedback,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::DnsCompatibilityRecheck,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::DnsObservationStart,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlReadOnly,
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::DnsObservationGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlReadOnly,
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::CtlSecurityAckPreview,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlReadOnly,
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::CtlSecurityAckConfirm,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlSecurityWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::CtlSecurityAlertsList,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        // The automation and writer ceilings contain the read-only profile.
        // The handler still requires the read-only profile and OS elevation.
        allowed_clients: &[
            IpcClientProfile::CtlReadOnly,
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::CtlSecuritySummary,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlReadOnly,
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::CtlDiagnosticEventsList,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlReadOnly,
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::CtlConnectionPreview,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlReadOnly,
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::CtlRulesPreview,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlReadOnly,
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::CtlRulesConfirm,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::CtlConnectionPropose,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlReadOnly,
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::CtlConnectionConfirm,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ContractNegotiate,
        class: IpcInteractionClass::HealthCheck,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_HANDSHAKE,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ServiceHealthGet,
        class: IpcInteractionClass::HealthCheck,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::SnapshotInitialGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::SnapshotInterfacesGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_OBSERVATION,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::SnapshotDiagnosticsGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::StatusUpdatesPoll,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    // The tray lives on push events — it is how it shows service state
    // without polling. Marked GUI-only while nothing enforced the field;
    // enforcing it as written would have silenced the tray.
    IpcOperationSpec {
        name: IpcOperationName::StatusUpdatesSubscribe,
        class: IpcInteractionClass::EventUpdate,
        execution: IpcExecutionModel::AsyncAccepted,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::MutationSubmit,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::AsyncWithOperationHandle,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::OperationStatusGet,
        class: IpcInteractionClass::LongRunningOperation,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &[
            IpcClientProfile::GuiInteractive,
            IpcClientProfile::TrayLightweight,
            IpcClientProfile::Tui,
            IpcClientProfile::CtlRulesWriter,
            IpcClientProfile::CtlConnectionWriter,
            IpcClientProfile::CtlSecurityWriter,
            IpcClientProfile::CtlAutomation,
        ],
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::InterfacesRefreshRequest,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::AsyncWithOperationHandle,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RollbackRequest,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::AsyncWithOperationHandle,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        // By default the caller's own rules; the baseline form is class-gated.
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ProductImpactDisableTemporary,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::AsyncWithOperationHandle,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::LogsList,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        // The console too: `diag logs` must read through the service, which
        // scopes the answer to the caller — the files on disk are unscoped.
        allowed_clients: &CLIENTS_ALL,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::AuditList,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::SecurityAlertsList,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RulesList,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_OBSERVATION,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RoutePolicyUpdate,
        // User-scoped write — classed as Command (mutation) but does
        // NOT require service-mutation-privilege because the data is
        // per-SID user configuration, not service-global policy.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RouteLinkProviderSet,
        // User-scoped per-SID write — same pattern as RoutePolicyUpdate.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::DohResolversGet,
        // Read the shared resolver baseline — a plain query.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::DohResolversSet,
        // Machine-wide baseline edit → privileged (elevation), unlike the
        // per-SID route-policy writes.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::LocalDnsSuffixesGet,
        // Read the shared suffix list and the network's offer — a plain query.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::LocalDnsSuffixesSet,
        // Machine-wide list edit: an administrator's change, like the DoH list.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::SeedFromBrowserHistory,
        // Opt-in per-user maintenance command; reads the caller's own browser
        // history and resolves their rule hosts — no elevation, runs async.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::MigrationStatusGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TRAY,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::MigrationMarkComplete,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TRAY,
        requires_service_mutation_privilege: false,
    },
    // ── Settings ops ────────────────────────────────────────
    IpcOperationSpec {
        name: IpcOperationName::RetentionSettingsGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RetentionSettingsSet,
        // Service-global policy — admin gate enforced by the
        // identity check on the named-pipe transport.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    // Operational-log + audit NDJSON retention config.
    IpcOperationSpec {
        name: IpcOperationName::LogRetentionConfigGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::LogRetentionConfigSet,
        // Service-global policy; a CHANGE is refused in the handler unless the
        // caller is elevated. Pipe identity decides WHICH process may ask, never
        // whether it may change this.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::ApplyFailurePolicyGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ApplyFailurePolicySet,
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::StorageUsageGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RoutingPauseGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RoutingPauseToggle,
        // User-scoped per-SID write — same pattern as RoutePolicyUpdate.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::AutostartGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TRAY,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ExplainGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::DiagnosticsExportArchive,
        // No domain mutation — produces a derived artifact on disk.
        // Classed as Query so it does not enter the mutation queue.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        // The console too: asking the service for the archive is the whole
        // reason `nrr-cli` speaks IPC at all — it must not assemble a second one.
        allowed_clients: &CLIENTS_ALL,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ServiceStabilityConfigGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ServiceStabilityConfigSet,
        // Service-global stability policy — admin-gated upstream, same
        // pattern as `ApplyFailurePolicySet`.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::LogsClear,
        // Deletes every user's and the service's operational logs, so it needs
        // an administrator. Audit trail is never affected. Not the tray.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::CacheClear,
        // Clears the machine's FQDN/IP resolution cache (rebuildable DB), so it
        // needs an administrator. Audit / service-state DBs are never affected.
        // Not the tray.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::CacheEntriesList,
        // Read-only paginated view of the FQDN/IP cache. Pure query — no
        // mutation queue, no elevation. Not the tray (tray has no UX for it).
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::PresetExportGet,
        // Read-only export of the active revision's rules for one route
        // as canonical rules-file txt bytes (base64-wrapped). Not the tray:
        // tray has no file-picker UX. Pure read, no mutation queue.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::SettingsExportFull,
        // Read-only export of adapter bindings + rules paths + behavior
        // mode as YAML (docs/en/rules-file-format.md Settings Export Format). Not the tray, pure read.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RulesMergePreview,
        // Read-only two-way merge preview (file text vs the caller's active
        // revision). Pure query — no mutation queue, no elevation. Not the tray
        // (tray has no merge UX).
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ConnTraceEntriesList,
        // Read-only paginated view of recently-observed outbound connections
        // (in-memory ring). Pure query — no mutation queue, no elevation.
        // Not the tray (tray has no UX for it).
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ConnTraceOutageBlocksList,
        // The caller's own outage list, read from memory. The tray's notice
        // opens it in the window, so the tray itself never asks.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ThirdPartyComponentsList,
        // Attribution + live integrity of the shipped third-party binaries.
        // Pure read — hashes a file and checks its signature, changes nothing.
        // Not the tray (the tray has no About surface).
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    // ── Traffic counter ────────────────────────────────────────
    IpcOperationSpec {
        name: IpcOperationName::TrafficStatsGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::TrafficHistoryMergeSet,
        // The ledger it rewrites is machine-wide, exactly like the settings
        // below, so the answer carries the same gate. Joining two connections'
        // history is not a per-user preference.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::TrafficStatsSet,
        // Accounting is machine-wide, so a CHANGE is refused in the handler unless
        // the caller is elevated; saving the row back untouched always passes.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::TrafficStatsClear,
        // Erases what the whole machine did, so the CLASS refuses an unelevated
        // caller outright — there is no unchanged-save case for a wipe.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: true,
    },
    IpcOperationSpec {
        name: IpcOperationName::AutoRuleCandidatesProbe,
        // The caller's own suggestions, examined on their own machine — no
        // elevation, not the tray (the tray offers no probing surface).
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RefusingAnchorSet,
        // The caller's own observation about their own site.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    // ── Local networks under the kill-switch ───────────────────
    // Read-only, and the tray offers the local-network question.
    IpcOperationSpec {
        name: IpcOperationName::LocalNetworksGet,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::LocalNetworksSet,
        // The caller's OWN exemptions — per-SID, like every other route policy
        // a non-elevated user may change for themselves.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    // ── Companion-domain suggestions ────────────────────────
    IpcOperationSpec {
        name: IpcOperationName::AutoRuleCandidatesList,
        // Read of an in-memory per-SID registry. GUI + TRAY: the tray is the
        // prompt surface, so tray access is what makes the feature exist.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::AutoRuleCandidatesAccept,
        // Writes the caller's OWN rules — user-scoped, no elevation, exactly
        // like `route.policy.update`. A user accepting a suggestion about
        // their own routing must never meet a UAC prompt.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::AutoRuleCandidatesDismiss,
        // Persists a per-SID refusal — same user-scoped, non-elevated shape.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::AutoRuleDismissedList,
        // Read of the durable per-SID refusal record. GUI + TRAY, same
        // reachability rationale as AutoRuleCandidatesList.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::AutoRuleDismissedRestore,
        // Undoes the caller's OWN refusal — user-scoped, no elevation, same
        // stance as AutoRuleCandidatesDismiss.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::AutoRuleCandidatesForget,
        // Drops the caller's own answer to their own suggestion — nothing
        // outside their SID moves, so no elevation.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    // ── Block-notice mutes + notice-driven routing ──────────────────
    IpcOperationSpec {
        name: IpcOperationName::BlockNoticeJournalList,
        // Read of the caller's own undelivered notices. Whichever surface
        // comes up first is the one that shows them.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::BlockNoticeJournalAck,
        // Drops the caller's own backlog entries once shown — their data,
        // their surface, no elevation.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::BlockNoticeMutesList,
        // Read of durable per-SID storage. GUI + TRAY: the tray is the
        // surface the notice (and its mute action) appear on.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::BlockNoticeMutesSet,
        // Writes the caller's OWN mute set — user-scoped, no elevation,
        // exactly like `autorules.candidates.accept`.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::BlockNoticeMutesRemove,
        // Undoes one of the caller's own mutes — same user-scoped,
        // non-elevated shape.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::BlockNoticeMutesClear,
        // Undoes every one of the caller's own mutes — same shape.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::BlockNoticeRouteToSecondary,
        // Writes the caller's OWN rules through the companion-domain
        // authoring path — user-scoped, no elevation, exactly like
        // `autorules.candidates.accept`.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::PrincipalDataPurge,
        // Caller's own state, no elevation. Not the tray: the tray never
        // triggers full reset.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::PrincipalDataCount,
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    // ── Check verdicts of `?` rules ─────────────────────────────
    IpcOperationSpec {
        name: IpcOperationName::VerifyVerdictsList,
        // In-memory per-SID read. The tray shows the notice too.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::VerifyVerdictsAccept,
        // Rewrites the caller's OWN rules — no elevation, like
        // `autorules.candidates.accept`.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::VerifyVerdictsDismiss,
        // Marks the caller's own in-memory verdicts.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_POLICY_SURFACES,
        requires_service_mutation_privilege: false,
    },
    // ── A VPN's gateway ─────────────────────────────────────────
    IpcOperationSpec {
        name: IpcOperationName::VpnGatewayCandidatesList,
        // In-memory read of the connection trace, scoped to the caller. Not
        // the tray: the rule is added in the window or the terminal.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    // ── Recent rule changes ─────────────────────────────────────
    IpcOperationSpec {
        name: IpcOperationName::RulesRecentChangesList,
        // The caller's own revisions, compared on demand. The window and the
        // terminal show it; the tray undoes its own add from what it sent.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    // ── Connection history ──────────────────────────────────────
    IpcOperationSpec {
        name: IpcOperationName::ConnHistoryList,
        // The caller's own history, read when the panel asks. Not the tray.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ConnHistoryClear,
        // Erases the caller's OWN history — user-scoped, no elevation.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::ConnHistorySettingsSet,
        // The caller's OWN on/off and period — user-scoped, no elevation.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::SiteCheckRun,
        // The caller's own site check with discovery enabled.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::SiteCheckRunOnly,
        // A distinct operation prevents an older server from running discovery.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::SiteCheckResultGet,
        // The caller's own latest check, read from memory.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    // ── What a rule by path covers ──────────────────────────────
    IpcOperationSpec {
        name: IpcOperationName::RulesAppPathCoverageGet,
        // The rule form's count, over the caller's own folders. The tray adds
        // no rule by path.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    // ── Applying a rule despite the protection of system programs ──
    IpcOperationSpec {
        name: IpcOperationName::RulesOverridePreview,
        // What confirming would let the rule take. The window and the
        // terminal confirm; the tray only names the rule.
        class: IpcInteractionClass::Query,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RulesOverrideGrant,
        // The handler asks for an administrator itself when the rule reaches
        // past the caller.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RulesOverrideRevoke,
        // Taking a confirmation back only restores the protection.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
    IpcOperationSpec {
        name: IpcOperationName::RouteVpnGatewaysSet,
        // The caller's own answer to "let this VPN through". Asked in the
        // window and the terminal; the tray only says a question is waiting.
        class: IpcInteractionClass::Command,
        execution: IpcExecutionModel::SyncReply,
        allowed_clients: &CLIENTS_GUI_AND_TUI,
        requires_service_mutation_privilege: false,
    },
];

pub fn ipc_operation_catalog() -> &'static [IpcOperationSpec] {
    &IPC_OPERATION_CATALOG
}

/// The catalogue entry for one operation, or `None` when the slug is unknown.
pub fn ipc_operation_spec(name: IpcOperationName) -> Option<&'static IpcOperationSpec> {
    IPC_OPERATION_CATALOG.iter().find(|spec| spec.name == name)
}
