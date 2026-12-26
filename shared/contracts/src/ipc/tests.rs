#![allow(clippy::assertions_on_constants)]

use super::{
    ipc_lifecycle_stages, ipc_operation_catalog, ipc_operation_spec, CompatibilityClientBehavior,
    IpcClientProfile, IpcExecutionModel, IpcInteractionClass, IpcOperationName, IpcOperationSpec,
    VersionCompatibilityCase, IPC_CONTRACT_VERSION_POLICY, IPC_CORRELATION_MODEL,
    IPC_ENVELOPE_PAYLOAD_BOUNDARY, IPC_RETRY_POLICY, IPC_STATE_UPDATE_MODEL,
    IPC_VERSION_COMPATIBILITY_MATRIX,
};
use std::collections::HashSet;
use std::str::FromStr;

#[test]
fn taxonomy_contains_required_interaction_classes() {
    let classes = IpcInteractionClass::ALL;
    assert!(classes.contains(&IpcInteractionClass::Query));
    assert!(classes.contains(&IpcInteractionClass::Command));
    assert!(classes.contains(&IpcInteractionClass::LongRunningOperation));
    assert!(classes.contains(&IpcInteractionClass::EventUpdate));
    assert!(classes.contains(&IpcInteractionClass::HealthCheck));
}

#[test]
fn catalog_uses_canonical_operation_names_and_non_empty_client_sets() {
    let catalog = ipc_operation_catalog();
    let mut names = HashSet::new();
    for item in catalog {
        assert!(!item.allowed_clients.is_empty());
        assert!(names.insert(item.name.slug()));
    }
    assert_eq!(catalog.len(), IpcOperationName::ALL.len());
}

fn open_to(item: &IpcOperationSpec, profile: IpcClientProfile) -> bool {
    item.allowed_clients.contains(&profile)
}

#[test]
#[allow(clippy::expect_used)]
fn managed_policy_review_queue_operations_do_not_grant_rule_mutation_authority() {
    use crate::ipc_transport::{canonical_operation_class, IpcOperationClass};

    for (slug, class, wire_class) in [
        (
            "managed-policy.status.get",
            IpcInteractionClass::Query,
            IpcOperationClass::ReadSnapshot,
        ),
        (
            "managed-policy.requests.list",
            IpcInteractionClass::Query,
            IpcOperationClass::ReadSnapshot,
        ),
        (
            "managed-policy.requests.submit",
            IpcInteractionClass::Command,
            IpcOperationClass::UserScopedConfiguration,
        ),
    ] {
        let op = IpcOperationName::from_slug(slug).expect("managed policy operation");
        let spec = ipc_operation_spec(op).expect("catalogued operation");
        assert_eq!(spec.class, class);
        assert_eq!(spec.execution, IpcExecutionModel::SyncReply);
        assert!(open_to(spec, IpcClientProfile::GuiInteractive));
        assert!(open_to(spec, IpcClientProfile::Tui));
        assert!(!open_to(spec, IpcClientProfile::CtlAutomation));
        assert!(!spec.requires_service_mutation_privilege);
        assert_eq!(
            canonical_operation_class(op, &serde_json::json!({"admin-baseline": true})),
            wire_class
        );
    }
}

#[test]
fn automation_dns_start_is_explicit_and_never_grants_manual_recovery() {
    let profile = IpcClientProfile::CtlReadOnly;
    let start = IpcOperationName::from_slug("dns.observation.start").expect("observation start");
    let get = IpcOperationName::from_slug("dns.observation.get").expect("observation get");
    for spec in ipc_operation_catalog() {
        if matches!(spec.name, IpcOperationName::DnsCompatibilityRecheck) {
            assert!(!open_to(spec, profile));
        }
        if spec.name == start || spec.name == get {
            assert_eq!(
                spec.allowed_clients,
                &[
                    profile,
                    IpcClientProfile::CtlRulesWriter,
                    IpcClientProfile::CtlConnectionWriter,
                    IpcClientProfile::CtlAutomation,
                ]
            );
            assert!(!spec.requires_service_mutation_privilege);
        }
    }
}

#[test]
fn automation_profile_is_read_only_and_cannot_widen_at_negotiation() {
    let automation = IpcClientProfile::from_str("ctl-read-only")
        .expect("the automation client needs a separate profile");
    assert!(!automation.may_prompt_for_elevation());
    for spec in ipc_operation_catalog() {
        assert_eq!(
            open_to(spec, automation),
            matches!(
                spec.name,
                IpcOperationName::ContractNegotiate
                    | IpcOperationName::SnapshotInterfacesGet
                    | IpcOperationName::RulesList
                    | IpcOperationName::DnsObservationStart
                    | IpcOperationName::DnsObservationGet
                    | IpcOperationName::CtlDiagnosticEventsList
                    | IpcOperationName::CtlSecuritySummary
                    | IpcOperationName::CtlSecurityAlertsList
                    | IpcOperationName::CtlSecurityAckPreview
                    | IpcOperationName::CtlConnectionPreview
                    | IpcOperationName::CtlConnectionPropose
                    | IpcOperationName::CtlRulesPreview
            ),
            "automation profile must explicitly admit {}",
            spec.name.slug()
        );
    }
    for other in IpcClientProfile::ALL {
        for narrowed in [automation.narrowed_by(other), other.narrowed_by(automation)] {
            for spec in ipc_operation_catalog() {
                if open_to(spec, narrowed) {
                    assert!(open_to(spec, automation) && open_to(spec, other));
                }
            }
        }
    }
}

#[test]
fn ctl_writer_confirms_only_the_dedicated_rules_operation() {
    let writer = IpcClientProfile::CtlRulesWriter;
    assert!(!writer.may_prompt_for_elevation());
    assert!(writer.permits(crate::ipc_transport::IpcOperationClass::UserScopedMutation));
    assert!(open_to(
        ipc_operation_spec(IpcOperationName::CtlRulesConfirm).expect("confirm spec"),
        writer
    ));
    assert!(!open_to(
        ipc_operation_spec(IpcOperationName::MutationSubmit).expect("mutation spec"),
        writer
    ));
    assert_eq!(
        writer.narrowed_by(IpcClientProfile::CtlReadOnly),
        IpcClientProfile::CtlReadOnly
    );
    assert_eq!(
        IpcClientProfile::CtlReadOnly.narrowed_by(writer),
        IpcClientProfile::Denied
    );
    for observed in IpcClientProfile::ALL {
        if observed != writer && observed != IpcClientProfile::CtlAutomation {
            assert_ne!(
                observed.narrowed_by(writer),
                writer,
                "a declaration cannot widen {observed:?}"
            );
        }
    }
}

#[test]
fn browser_native_profile_cannot_read_logs_or_gain_authority_by_declaring_another_profile() {
    let browser = IpcClientProfile::from_str("browser-native")
        .expect("a browser host needs its own least-privilege profile");
    assert!(!browser.may_prompt_for_elevation());
    for spec in ipc_operation_catalog() {
        assert_eq!(
            open_to(spec, browser),
            matches!(
                spec.name,
                IpcOperationName::ContractNegotiate | IpcOperationName::BrowserPolicyGet
            ),
            "browser host must not receive {}",
            spec.name.slug()
        );
    }
    for declared in IpcClientProfile::ALL {
        let narrowed = browser.narrowed_by(declared);
        for spec in ipc_operation_catalog() {
            if open_to(spec, narrowed) && spec.name != IpcOperationName::BrowserPolicyGet {
                assert!(open_to(spec, browser) && open_to(spec, declared));
            }
        }
    }
}

/// `is_within` places the tray and the terminal inside the window, and that is
/// only true while every operation open to either is also open to the window.
/// The day a tray-only or terminal-only operation lands, the order is fiction
/// again — and `narrowed_by` would then quietly take a capability away from a
/// caller that declared itself the narrower surface.
#[test]
fn no_operation_is_open_to_a_narrower_surface_but_closed_to_the_gui() {
    for narrower in [IpcClientProfile::TrayLightweight, IpcClientProfile::Tui] {
        for item in ipc_operation_catalog() {
            if item.allowed_clients.contains(&narrower) {
                assert!(
                    open_to(item, IpcClientProfile::GuiInteractive),
                    "{} is open to {} but not the window",
                    item.name.slug(),
                    narrower.slug(),
                );
            }
        }
    }
}

/// A declaration can only ever narrow. The console case always held; the
/// window declaring itself the tray did not — it fell through to "whatever
/// the OS proved" and kept window capabilities.
#[test]
fn a_declaration_narrows_and_never_widens() {
    use IpcClientProfile::{AdminConsole, GuiInteractive, TrayLightweight, Tui};
    // Proven window, declared tray: taken at its word.
    assert_eq!(GuiInteractive.narrowed_by(TrayLightweight), TrayLightweight);
    // Proven tray, declared window: the proof stands.
    assert_eq!(TrayLightweight.narrowed_by(GuiInteractive), TrayLightweight);
    // The terminal sits inside the window the same way.
    assert_eq!(GuiInteractive.narrowed_by(Tui), Tui);
    assert_eq!(Tui.narrowed_by(GuiInteractive), Tui);
    // Tray and terminal each hold what the other lacks: only the console is
    // inside both.
    assert_eq!(TrayLightweight.narrowed_by(Tui), AdminConsole);
    assert_eq!(Tui.narrowed_by(TrayLightweight), AdminConsole);
    // The console is narrowest among the existing application surfaces.
    for profile in [GuiInteractive, TrayLightweight, AdminConsole, Tui] {
        assert_eq!(profile.narrowed_by(AdminConsole), AdminConsole);
        assert_eq!(AdminConsole.narrowed_by(profile), AdminConsole);
    }
    // A profile narrowed by itself is itself.
    for profile in IpcClientProfile::ALL {
        assert_eq!(profile.narrowed_by(profile), profile);
    }
}

/// The narrowing never hands out an operation either side lacks.
#[test]
fn narrowing_keeps_only_what_both_profiles_may_invoke() {
    for proven in IpcClientProfile::ALL {
        for declared in IpcClientProfile::ALL {
            let narrowed = proven.narrowed_by(declared);
            for item in ipc_operation_catalog() {
                // Linux additionally checks the transport's original profile for
                // this personal query; Windows refuses the browser query.
                if item.allowed_clients.contains(&narrowed)
                    && !(narrowed == IpcClientProfile::BrowserNative
                        && item.name == IpcOperationName::BrowserPolicyGet)
                {
                    assert!(
                        item.allowed_clients.contains(&proven)
                            && item.allowed_clients.contains(&declared),
                        "{proven:?} narrowed by {declared:?} reaches {}",
                        item.name.slug(),
                    );
                }
            }
        }
    }
}

/// The terminal is the window's policy surface minus the desktop session:
/// exactly these are closed to it, and nothing else the window may do.
#[test]
fn the_terminal_has_every_window_operation_but_the_desktop_session_ones() {
    let desktop_only = [
        IpcOperationName::AutostartGet,
        IpcOperationName::MigrationStatusGet,
        IpcOperationName::MigrationMarkComplete,
    ];
    for item in ipc_operation_catalog() {
        let gui = open_to(item, IpcClientProfile::GuiInteractive);
        let tui = open_to(item, IpcClientProfile::Tui);
        if desktop_only.contains(&item.name) {
            assert!(gui && !tui, "{}", item.name.slug());
        } else {
            assert_eq!(gui, tui, "{}", item.name.slug());
        }
    }
}

/// The window and the terminal may be prompted for elevation; the tray and the
/// console never are.
#[test]
fn only_the_window_and_the_terminal_may_be_prompted_for_elevation() {
    for profile in IpcClientProfile::ALL {
        assert_eq!(
            profile.may_prompt_for_elevation(),
            matches!(
                profile,
                IpcClientProfile::GuiInteractive | IpcClientProfile::Tui
            ),
            "{}",
            profile.slug()
        );
    }
}

#[test]
fn gui_and_tray_profiles_have_different_capabilities() {
    // The distinction is real and enforced (see the dispatcher's
    // `allowed_clients` check): there are operations only the window may
    // invoke. Pinned as a PROPERTY of the catalogue rather than to one
    // operation — pinning `StatusUpdatesSubscribe` said the tray may not
    // subscribe to push events, which is how the tray works, and the field
    // was not enforced at the time so nothing contradicted it.
    let catalog = ipc_operation_catalog();
    let gui_only: Vec<_> = catalog
        .iter()
        .filter(|item| {
            item.allowed_clients
                .contains(&IpcClientProfile::GuiInteractive)
                && !item
                    .allowed_clients
                    .contains(&IpcClientProfile::TrayLightweight)
        })
        .collect();
    assert!(
        !gui_only.is_empty(),
        "the tray is meant to be the narrower surface"
    );
    // The tray must remain a subset of the window; dedicated automation
    // operations need not be admitted to either interactive surface.
    assert!(catalog
        .iter()
        .filter(|item| item
            .allowed_clients
            .contains(&IpcClientProfile::TrayLightweight))
        .all(|item| item
            .allowed_clients
            .contains(&IpcClientProfile::GuiInteractive)));
}

#[test]
fn interfaces_refresh_request_does_not_require_mutation_privilege() {
    // The external-IP probe / adapter refresh persists nothing and must
    // be callable by a non-elevated GUI or tray session without a UAC
    // prompt. Regression pin for the catalog flag driving the
    // service-side elevation gate.
    let catalog = ipc_operation_catalog();
    let spec = catalog
        .iter()
        .find(|item| item.name == IpcOperationName::InterfacesRefreshRequest)
        .expect("InterfacesRefreshRequest must be in the catalog");
    assert!(!spec.requires_service_mutation_privilege);
}

#[test]
#[allow(clippy::expect_used)]
fn auto_rule_candidate_ops_are_tray_reachable_and_never_elevated() {
    // The tray is the surface that OFFERS a companion-domain suggestion and
    // the surface the user answers it on, so every op — including
    // reviewing and undoing a past refusal — must admit the tray profile.
    // None of them may require elevation: they read and write the
    // caller's own rules, and a UAC prompt in that flow would make the
    // feature unusable for the non-admin session it exists for.
    let catalog = ipc_operation_catalog();
    for name in [
        IpcOperationName::AutoRuleCandidatesList,
        IpcOperationName::AutoRuleCandidatesAccept,
        IpcOperationName::AutoRuleCandidatesDismiss,
        IpcOperationName::AutoRuleDismissedList,
        IpcOperationName::AutoRuleDismissedRestore,
        IpcOperationName::AutoRuleCandidatesForget,
    ] {
        let spec = catalog
            .iter()
            .find(|item| item.name == name)
            .expect("auto-rule op must be in the catalog");
        assert!(
            spec.allowed_clients
                .contains(&IpcClientProfile::TrayLightweight),
            "{} must be callable from the tray",
            name.slug()
        );
        assert!(
            !spec.requires_service_mutation_privilege,
            "{} must not require elevation",
            name.slug()
        );
        assert_eq!(IpcOperationName::from_slug(name.slug()), Some(name));
    }
}

#[test]
#[allow(clippy::expect_used)]
fn block_notice_ops_are_tray_reachable_and_never_elevated() {
    // The tray is the surface the block notice — and its mute / "route
    // this" actions — appear on, so every op must admit the tray profile
    // and none may require elevation: they act on the caller's own
    // notices and their own rules.
    let catalog = ipc_operation_catalog();
    for name in [
        IpcOperationName::BlockNoticeJournalList,
        IpcOperationName::BlockNoticeJournalAck,
        IpcOperationName::BlockNoticeMutesList,
        IpcOperationName::BlockNoticeMutesSet,
        IpcOperationName::BlockNoticeMutesRemove,
        IpcOperationName::BlockNoticeMutesClear,
        IpcOperationName::BlockNoticeRouteToSecondary,
    ] {
        let spec = catalog
            .iter()
            .find(|item| item.name == name)
            .expect("block-notice op must be in the catalog");
        assert!(
            spec.allowed_clients
                .contains(&IpcClientProfile::TrayLightweight),
            "{} must be callable from the tray",
            name.slug()
        );
        assert!(
            !spec.requires_service_mutation_privilege,
            "{} must not require elevation",
            name.slug()
        );
        assert_eq!(IpcOperationName::from_slug(name.slug()), Some(name));
    }
}

#[test]
#[allow(clippy::expect_used)]
fn verify_verdict_ops_reach_every_policy_surface_and_never_elevate() {
    // The notice is shown in the window, the tray and the terminal, and the
    // answer rewrites the caller's own rules only.
    let catalog = ipc_operation_catalog();
    for name in [
        IpcOperationName::VerifyVerdictsList,
        IpcOperationName::VerifyVerdictsAccept,
        IpcOperationName::VerifyVerdictsDismiss,
    ] {
        let spec = catalog
            .iter()
            .find(|item| item.name == name)
            .expect("verdict op must be in the catalog");
        for profile in [
            IpcClientProfile::GuiInteractive,
            IpcClientProfile::TrayLightweight,
            IpcClientProfile::Tui,
        ] {
            assert!(
                spec.allowed_clients.contains(&profile),
                "{} must be callable from {profile:?}",
                name.slug()
            );
        }
        assert!(
            !spec.requires_service_mutation_privilege,
            "{} must not require elevation",
            name.slug()
        );
        assert_eq!(IpcOperationName::from_slug(name.slug()), Some(name));
    }
}

#[test]
fn async_operations_return_operation_handle_when_required() {
    let catalog = ipc_operation_catalog();
    assert!(catalog.iter().any(|item| {
        item.name == IpcOperationName::MutationSubmit
            && item.execution == IpcExecutionModel::AsyncWithOperationHandle
    }));
}

#[test]
fn lifecycle_and_version_policy_are_explicit() {
    assert_eq!(ipc_lifecycle_stages().len(), 5);
    assert!(IPC_CONTRACT_VERSION_POLICY.contract_version_in_envelope);
    assert!(IPC_CONTRACT_VERSION_POLICY.explicit_negotiation_required);
    assert!(IPC_CONTRACT_VERSION_POLICY.reject_incompatible_versions);
    assert!(IPC_STATE_UPDATE_MODEL.default_model == super::IpcUpdateModel::Hybrid);
}

#[test]
fn correlation_model_requires_request_operation_source_and_contract_version() {
    assert!(IPC_CORRELATION_MODEL.request_id_required);
    assert!(IPC_CORRELATION_MODEL.operation_id_required_for_async);
    assert!(IPC_CORRELATION_MODEL.causation_source_required);
    assert!(IPC_CORRELATION_MODEL.contract_version_required);
    assert_eq!(IPC_CORRELATION_MODEL.allowed_sources.len(), 3);
}

#[test]
fn idempotency_and_retry_policy_are_explicit_for_ambiguous_timeouts() {
    assert!(IPC_RETRY_POLICY.require_idempotency_key_for_mutations);
    assert!(IPC_RETRY_POLICY.timeout_outcome_is_ambiguous);
    assert!(IPC_RETRY_POLICY.require_status_read_after_ambiguous_timeout);
    assert_eq!(IPC_RETRY_POLICY.max_safe_retry_attempts, 3);
}

#[test]
fn transport_envelope_boundary_is_separate_from_payload() {
    assert!(IPC_ENVELOPE_PAYLOAD_BOUNDARY.payload_is_transport_agnostic);
    assert!(IPC_ENVELOPE_PAYLOAD_BOUNDARY.forbid_transport_metadata_inside_payload);
    assert!(IPC_ENVELOPE_PAYLOAD_BOUNDARY.envelope_fields.len() >= 6);
}

/// Every profile the SSOT can WRITE, it must also be able to READ. The
/// console's spelling was missing from the parser, so the one profile that
/// exists to be restricted could not survive a round trip through text.
#[test]
fn every_client_profile_round_trips_through_its_slug() {
    for profile in IpcClientProfile::ALL {
        assert_eq!(
            IpcClientProfile::from_str(profile.slug()),
            Ok(profile),
            "{} does not parse back",
            profile.slug()
        );
    }
    assert_eq!(
        IpcClientProfile::from_str("console"),
        Ok(IpcClientProfile::AdminConsole)
    );
    assert!(IpcClientProfile::from_str("nonsense").is_err());
}

#[test]
fn version_compatibility_matrix_defines_client_behavior_per_case() {
    let rules = IPC_VERSION_COMPATIBILITY_MATRIX.rules;
    assert!(rules.iter().any(|rule| {
        rule.case == VersionCompatibilityCase::OlderService
            && rule.behavior == CompatibilityClientBehavior::ProceedWithCompatibleSubset
    }));
    assert!(rules.iter().any(|rule| {
        rule.case == VersionCompatibilityCase::NewerService
            && rule.behavior == CompatibilityClientBehavior::RequireCapabilityNegotiation
    }));
    assert!(rules.iter().any(|rule| {
        rule.case == VersionCompatibilityCase::IncompatibleContract
            && rule.behavior == CompatibilityClientBehavior::HardFailAndPromptUpgrade
    }));
}

/// The launcher answers autostart in the user's own session; a service that
/// accepted it would write the SYSTEM or root profile.
#[test]
fn the_service_has_no_autostart_toggle() {
    assert_eq!(IpcOperationName::from_slug("autostart.toggle"), None);
    assert!(ipc_operation_catalog()
        .iter()
        .all(|item| item.name.slug() != "autostart.toggle"));
}

#[test]
fn ctl_connection_writer_is_a_separate_narrowed_automation_profile() {
    let observed = IpcClientProfile::from_str("ctl-automation").expect("automation ceiling");
    let rules = IpcClientProfile::from_str("ctl-rules-writer").expect("rules profile");
    let connection =
        IpcClientProfile::from_str("ctl-connection-writer").expect("connection profile");
    let read = IpcClientProfile::CtlReadOnly;
    assert_eq!(observed.narrowed_by(connection), connection);
    assert_eq!(observed.narrowed_by(rules), rules);
    assert_eq!(connection.narrowed_by(read), read);
    assert_ne!(connection.narrowed_by(rules), rules);
    assert_ne!(read.narrowed_by(connection), connection);
    assert!(!connection.may_prompt_for_elevation());
}

#[test]
fn connection_confirm_is_restricted_to_its_own_writer_profile() {
    let confirm = IpcOperationName::from_slug("ctl.connection.confirm")
        .expect("connection confirm operation");
    let spec = ipc_operation_spec(confirm).expect("connection confirm catalog");
    let writer = IpcClientProfile::from_str("ctl-connection-writer").expect("connection writer");
    assert!(open_to(spec, writer));
    assert!(!open_to(spec, IpcClientProfile::CtlReadOnly));
    assert!(!open_to(spec, IpcClientProfile::CtlRulesWriter));
}

#[test]
fn ctl_can_list_security_alerts_without_general_diagnostics_access() {
    let operation = IpcOperationName::from_slug("ctl.security.alerts.list")
        .expect("an administrator must inspect active alerts without the graphical UI");
    let spec = ipc_operation_spec(operation).expect("limited alerts catalog entry");
    assert!(open_to(spec, IpcClientProfile::CtlReadOnly));
    assert!(!open_to(spec, IpcClientProfile::BrowserNative));
    assert!(!open_to(spec, IpcClientProfile::AdminConsole));
    assert!(!open_to(
        ipc_operation_spec(IpcOperationName::SecurityAlertsList).expect("alerts"),
        IpcClientProfile::CtlReadOnly
    ));
}

#[test]
fn ctl_alert_readonly_narrowing_never_exceeds_proven_ceiling() {
    let read = IpcClientProfile::CtlReadOnly;
    let spec = ipc_operation_spec(IpcOperationName::CtlSecurityAlertsList).expect("alerts spec");
    for ceiling in [
        IpcClientProfile::CtlAutomation,
        IpcClientProfile::CtlRulesWriter,
        IpcClientProfile::CtlConnectionWriter,
    ] {
        assert_eq!(ceiling.narrowed_by(read), read);
        assert!(
            open_to(spec, ceiling),
            "narrowed read-only cannot gain an operation absent from {ceiling:?}"
        );
    }
}

#[test]
fn ctl_can_explain_security_review_without_access_to_full_diagnostics() {
    let summary = IpcOperationName::from_slug("ctl.security.summary")
        .expect("a security review must be explainable without the graphical UI");
    let spec = ipc_operation_spec(summary).expect("security summary catalog entry");
    assert!(open_to(spec, IpcClientProfile::CtlReadOnly));
    assert!(!open_to(spec, IpcClientProfile::BrowserNative));
    assert!(!open_to(spec, IpcClientProfile::AdminConsole));
    for slug in ["snapshot.diagnostics.get", "security.alerts.list"] {
        let full = IpcOperationName::from_slug(slug).expect("existing diagnostic operation");
        assert!(!open_to(
            ipc_operation_spec(full).expect("catalog"),
            IpcClientProfile::CtlReadOnly
        ));
    }
}

#[test]
fn connection_proposal_is_available_after_narrowing_to_each_ctl_surface() {
    let propose = IpcOperationName::from_slug("ctl.connection.propose")
        .expect("connection proposal operation");
    let spec = ipc_operation_spec(propose).expect("connection proposal catalog");
    for profile in [
        IpcClientProfile::CtlReadOnly,
        IpcClientProfile::CtlRulesWriter,
        IpcClientProfile::CtlConnectionWriter,
        IpcClientProfile::CtlAutomation,
    ] {
        assert!(
            open_to(spec, profile),
            "{profile:?} cannot review a connection"
        );
    }
    assert!(!open_to(spec, IpcClientProfile::AdminConsole));
}
