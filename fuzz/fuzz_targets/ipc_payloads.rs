#![no_main]
//! Envelope payloads handed to typed request decoders and the client's typed
//! negotiation response decoder. A new `*Request` in
//! `nrr_shared::ipc_payloads` is added to the list below.

use libfuzzer_sys::fuzz_target;
use nrr_shared::ipc_payloads::*;
use nrr_shared::ipc_transport::IPC_MAX_MESSAGE_BYTES;

macro_rules! try_every {
    ($value:expr; $($request:ty),+ $(,)?) => {
        $( let _ = serde_json::from_value::<$request>($value.clone()); )+
    };
}

fuzz_target!(|data: &[u8]| {
    if data.len() > IPC_MAX_MESSAGE_BYTES {
        return;
    }
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    if let Some(host) = value.get("hostname").and_then(serde_json::Value::as_str) {
        let _ = valid_browser_hostname(host);
    }
    try_every!(value;
        ContractNegotiateRequest,
        ContractNegotiateResponse,
        BrowserPolicyGetRequest,
        BrowserPolicyGetResponse,
        BrowserPolicySecondarySetRequest,
        ManagedPolicyStatusGetRequest,
        ManagedPolicyRequestsListRequest,
        ManagedPolicyRequestsSubmitRequest,
        ServiceHealthRequest,
        SnapshotInterfacesRequest,
        SnapshotDiagnosticsRequest,
        LogsListRequest,
        AuditListRequest,
        SecurityAlertsRequest,
        OperationStatusRequest,
        ProductImpactDisableRequest,
        InterfacesRefreshRequest,
        StatusUpdatesSubscribeRequest,
        StatusUpdatesPollRequest,
        RollbackRequest,
        SnapshotInitialRequest,
        ExplainGetRequest,
        DiagnosticsExportArchiveRequest,
        LogsClearRequest,
        CacheClearRequest,
        CacheEntriesListRequest,
        ConnTraceEntriesListRequest,
        ConnTraceOutageBlocksRequest,
        RouteLinkProviderSetRequest,
        DohResolversSetRequest,
        RoutePolicyUpdateRequest,
        RulesListRequest,
        PresetExportGetRequest,
        SettingsExportFullRequest,
        MergePreviewRequest,
        MutationSubmitRequest,
        VerifyVerdictsListRequest,
        VerifyVerdictsAcceptRequest,
        VerifyVerdictsDismissRequest,
        MigrationStatusGetRequest,
        MigrationMarkCompleteRequest,
        RetentionSettingsGetRequest,
        RetentionSettingsSetRequest,
        LogRetentionConfigGetRequest,
        LogRetentionConfigSetRequest,
        ApplyFailurePolicyGetRequest,
        ApplyFailurePolicySetRequest,
        StorageUsageGetRequest,
        RoutingPauseGetRequest,
        RoutingPauseToggleRequest,
        AutostartGetRequest,
        LocalDnsSuffixesGetRequest,
        LocalDnsSuffixesSetRequest,
        ServiceStabilityConfigGetRequest,
        ServiceStabilityConfigSetRequest,
        ThirdPartyComponentsListRequest,
        AutoRuleCandidatesProbeRequest,
        RefusingAnchorSetRequest,
        LocalNetworksGetRequest,
        LocalNetworksSetRequest,
        AutoRuleCandidatesListRequest,
        AutoRuleCandidatesActionRequest,
        AutoRuleDismissedListRequest,
        AutoRuleDismissedRestoreRequest,
        BlockNoticeJournalListRequest,
        BlockNoticeJournalAckRequest,
        BlockNoticeMutesListRequest,
        BlockNoticeMutesSetRequest,
        BlockNoticeMutesRemoveRequest,
        BlockNoticeMutesClearRequest,
        BlockNoticeRouteToSecondaryRequest,
        PrincipalDataPurgeRequest,
        PrincipalDataCountRequest,
        TrafficStatsGetRequest,
        TrafficStatsSetRequest,
        TrafficHistoryMergeSetRequest,
        VpnGatewayCandidatesRequest,
        RulesRecentChangesRequest,
        ConnHistoryListRequest,
        ConnHistoryClearRequest,
        ConnHistorySettingsSetRequest,
        SiteCheckRequest,
        SiteCheckResultRequest,
        AppPathCoverageRequest,
        RuleOverridePreviewRequest,
        RuleOverrideGrantRequest,
        RuleOverrideRevokeRequest,
    );
    if let Ok(list) = serde_json::from_value::<ConnHistoryListRequest>(value) {
        if let Some(cursor) = list.pagination.cursor {
            let _ = ConnHistoryPageKey::decode(&cursor);
        }
    }
});
