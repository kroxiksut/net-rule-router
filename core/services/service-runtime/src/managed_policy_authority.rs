use nrr_domain::canonical::{CanonicalRuleBook, CanonicalRuleSet};
use nrr_domain::managed_policy::{ManagedPolicyConfiguration, ManagedPolicySnapshot};
use nrr_domain::user_principal::BASELINE_PRINCIPAL;
use nrr_shared::ipc::IpcOperationName;
use nrr_shared::ipc_payloads::MutationKind;
use nrr_storage::managed_policy::ManagedPolicyRepository;
use nrr_storage::managed_policy_transition::ManagedPolicyTransitionPhase;
use rusqlite::Connection;

use crate::ipc::{IpcError, IpcErrorCode, IpcRequestContext, IpcRequestEnvelope};
use crate::ipc_handlers::operation_status_store::OperationError;

const LOCK_MESSAGE: &str = "the designated managed-policy owner must authorize this change";

pub(crate) fn load(conn: &Connection) -> Result<ManagedPolicySnapshot, String> {
    ManagedPolicyRepository::new(conn)
        .get()
        .map_err(|error| error.to_string())
}

pub(crate) fn load_for_write(conn: &Connection) -> Result<ManagedPolicySnapshot, String> {
    let (snapshot, phase) = load_for_status(conn)?;
    if phase.is_some() {
        return Err(
            "the managed policy transition must be reconciled before another policy write".into(),
        );
    }
    Ok(snapshot)
}

/// Read the published configuration and its pending-recovery state in the
/// same storage transaction. No persisted phase proves live protection.
pub(crate) fn load_for_status(
    conn: &Connection,
) -> Result<(ManagedPolicySnapshot, Option<ManagedPolicyTransitionPhase>), String> {
    use nrr_storage::managed_policy_transition::{
        ManagedPolicyRecoveryState, ManagedPolicyTransitionRepository,
    };
    match ManagedPolicyTransitionRepository::new(conn)
        .recovery_state()
        .map_err(|error| error.to_string())?
    {
        ManagedPolicyRecoveryState::Stable(snapshot) => Ok((snapshot, None)),
        ManagedPolicyRecoveryState::RestorePrevious(record) => {
            Ok((record.previous, Some(record.phase)))
        }
        ManagedPolicyRecoveryState::ReconcileCommitted(record) => {
            Ok((record.proposed, Some(record.phase)))
        }
    }
}

pub(crate) fn effective_principal<'a>(
    configuration: &'a ManagedPolicyConfiguration,
    principal: &'a str,
) -> &'a str {
    if principal.is_empty() || principal == BASELINE_PRINCIPAL {
        return principal;
    }
    configuration
        .effective_owner()
        .map_or(principal, |owner| owner.as_stored())
}

pub(crate) fn permits_write(
    configuration: &ManagedPolicyConfiguration,
    caller: &str,
    target: &str,
) -> bool {
    configuration
        .effective_owner()
        .is_none_or(|owner| caller == owner.as_stored() && target == owner.as_stored())
}

pub(crate) fn rules_locked() -> OperationError {
    OperationError {
        args: Default::default(),
        code: IpcErrorCode::RulesLocked.client_slug().into(),
        message: LOCK_MESSAGE.into(),
    }
}

pub(crate) fn configuration_unavailable() -> OperationError {
    OperationError {
        args: Default::default(),
        code: IpcErrorCode::RecoveryRequired.client_slug().into(),
        message: "managed-policy configuration could not be read".into(),
    }
}

/// A temporary grant belongs to an independent rule book. Removing its
/// request from the enforcement copy also keeps path resolution from using it.
pub(crate) fn without_temporary_overrides(book: CanonicalRuleBook) -> CanonicalRuleBook {
    let strip = |set: CanonicalRuleSet| {
        if !set.rules().iter().any(|rule| {
            rule.app_match
                .as_ref()
                .is_some_and(|app| app.override_requested)
        }) {
            return set;
        }
        CanonicalRuleSet::from_rules(
            set.rules()
                .iter()
                .cloned()
                .map(|mut rule| {
                    if let Some(app) = rule.app_match.as_mut() {
                        app.override_requested = false;
                    }
                    rule
                })
                .collect(),
        )
    };
    CanonicalRuleBook {
        primary: strip(book.primary),
        secondary: strip(book.secondary),
    }
}

fn rule_mutation(request: &IpcRequestEnvelope) -> Option<MutationKind> {
    request
        .payload
        .get("mutation-kind")
        .and_then(|kind| serde_json::from_value(kind.clone()).ok())
}

pub(crate) fn guards_storage_write(
    request: &IpcRequestEnvelope,
    context: &IpcRequestContext,
) -> bool {
    use IpcOperationName::*;

    match request.operation {
        MutationSubmit => rule_mutation(request).is_some_and(|kind| {
            kind.changes_rules()
                || (matches!(
                    kind,
                    MutationKind::SecurityAlertAck | MutationKind::SecurityAlertResolve
                ) && !context.caller_is_elevated)
        }),
        RollbackRequest
        | CtlRulesPreview
        | CtlRulesConfirm
        | RoutePolicyUpdate
        | RouteLinkProviderSet
        | ApplyFailurePolicySet
        | RoutingPauseToggle
        | ProductImpactDisableTemporary
        | RefusingAnchorSet
        | LocalNetworksSet
        | AutoRuleCandidatesAccept
        | AutoRuleCandidatesDismiss
        | AutoRuleDismissedRestore
        | AutoRuleCandidatesForget
        | BlockNoticeRouteToSecondary
        | PrincipalDataPurge
        | VerifyVerdictsAccept
        | VerifyVerdictsDismiss
        | RulesOverrideGrant
        | RulesOverrideRevoke
        | RouteVpnGatewaysSet
        | CtlConnectionConfirm
        | DohResolversSet
        | LocalDnsSuffixesSet
        | ServiceStabilityConfigSet
        | BrowserPolicySecondarySet => true,
        ContractNegotiate
        | ManagedPolicyStatusGet
        | ManagedPolicyChange
        | ManagedPolicyRequestsList
        | ManagedPolicyRequestsSubmit
        | ManagedPolicyRequestsApprove
        | ManagedPolicyRequestsReject
        | BrowserPolicyGet
        | IpInsightConsentGet
        | IpInsightConsentPrepare
        | IpInsightConsentSet
        | ServiceHealthGet
        | SnapshotInitialGet
        | SnapshotInterfacesGet
        | SnapshotDiagnosticsGet
        | StatusUpdatesPoll
        | StatusUpdatesSubscribe
        | OperationStatusGet
        | InterfacesRefreshRequest
        | LogsList
        | AuditList
        | SecurityAlertsList
        | RulesList
        | DohResolversGet
        | LocalDnsSuffixesGet
        | SeedFromBrowserHistory
        | MigrationStatusGet
        | MigrationMarkComplete
        | RetentionSettingsGet
        | RetentionSettingsSet
        | ApplyFailurePolicyGet
        | StorageUsageGet
        | RoutingPauseGet
        | AutostartGet
        | ExplainGet
        | DiagnosticsExportArchive
        | ServiceStabilityConfigGet
        | LogsClear
        | CacheClear
        | CacheEntriesList
        | PresetExportGet
        | SettingsExportFull
        | RulesMergePreview
        | ConnTraceEntriesList
        | ConnTraceOutageBlocksList
        | LogRetentionConfigGet
        | LogRetentionConfigSet
        | ThirdPartyComponentsList
        | TrafficStatsGet
        | TrafficStatsSet
        | TrafficStatsClear
        | TrafficHistoryMergeSet
        | LocalNetworksGet
        | AutoRuleCandidatesProbe
        | AutoRuleDiscoveryFeedback
        | AutoRuleCandidatesList
        | AutoRuleDismissedList
        | BlockNoticeMutesList
        | DnsCompatibilityRecheck
        | DnsObservationStart
        | DnsObservationGet
        | CtlDiagnosticEventsList
        | CtlSecuritySummary
        | CtlSecurityAlertsList
        | CtlSecurityAckPreview
        | CtlSecurityAckConfirm
        | CtlConnectionPreview
        | CtlConnectionPropose
        | BlockNoticeMutesSet
        | BlockNoticeMutesRemove
        | BlockNoticeMutesClear
        | BlockNoticeJournalList
        | BlockNoticeJournalAck
        | PrincipalDataCount
        | VerifyVerdictsList
        | VpnGatewayCandidatesList
        | RulesRecentChangesList
        | ConnHistoryList
        | ConnHistoryClear
        | ConnHistorySettingsSet
        | SiteCheckRun
        | SiteCheckRunOnly
        | SiteCheckResultGet
        | RulesAppPathCoverageGet
        | RulesOverridePreview => false,
    }
}

/// A policy-changing operation is checked before handler validation or audit.
pub(crate) fn check_ipc(
    state: &std::sync::Mutex<Connection>,
    request: &IpcRequestEnvelope,
    context: &IpcRequestContext,
) -> Result<(), IpcError> {
    use IpcOperationName::*;

    if !guards_storage_write(request, context) {
        return Ok(());
    }
    let configuration =
        load_for_write(&crate::state_lock::lock_state(state)).map_err(|message| IpcError {
            code: IpcErrorCode::RecoveryRequired,
            message,
            diagnostics_id: None,
        })?;
    let baseline = match request.operation {
        MutationSubmit => request
            .payload
            .get("payload")
            .and_then(|payload| payload.get("admin-baseline")),
        RollbackRequest => request.payload.get("admin-baseline"),
        _ => None,
    }
    .and_then(|flag| flag.as_bool())
    .unwrap_or(false);
    let caller = context.caller_stored();
    let target = if baseline { BASELINE_PRINCIPAL } else { caller };
    // Managed mode retains personal data and has no temporary rule overrides.
    let requires_independent_mode = matches!(
        request.operation,
        PrincipalDataPurge
            | RulesOverrideGrant
            | RulesOverrideRevoke
            | ProductImpactDisableTemporary
            | RoutingPauseToggle
    );
    if !permits_write(configuration.configuration(), caller, target)
        || (configuration.enabled() && requires_independent_mode)
    {
        return Err(IpcError {
            code: IpcErrorCode::RulesLocked,
            message: LOCK_MESSAGE.into(),
            diagnostics_id: None,
        });
    }
    Ok(())
}
