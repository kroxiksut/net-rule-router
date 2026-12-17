use std::sync::{Arc, Mutex};

use nrr_domain::browser_policy::{
    BrowserChoice, BrowserPolicyScope, BrowserProfile, BrowserWebRtcPreference,
};
use nrr_domain::user_principal::UserPrincipal;
use nrr_shared::ipc::IpcClientProfile;
use nrr_shared::ipc_payloads::{
    BrowserPolicyField, BrowserPolicyGetRequest, BrowserPolicyGetResponse, BrowserPolicyQueryScope,
    BrowserPolicySecondarySetRequest, BrowserPolicySourceDto, BrowserRegionalChoiceDto,
    BrowserRegionalProfileDto, BrowserRegionalSnapshotDto, BrowserRegionalSnapshotState,
    BrowserWebRtcPreferenceDto, BROWSER_POLICY_GET_VERSION,
};
use nrr_storage::{
    browser_policy::BrowserPolicyRepository,
    ip_insight_observation::{IpInsightRepository, ObservationSnapshot},
};
use rusqlite::Connection;

use crate::ipc::{
    CheckedIpcHandler, HandlerOutcome, IpcError, IpcErrorCode, IpcHandler, IpcRequestContext,
    IpcRequestEnvelope, Prechecked,
};

pub(super) struct BrowserPolicyGet(pub Option<Arc<Mutex<Connection>>>);
pub(super) struct BrowserPolicySecondarySet(pub Option<Arc<Mutex<Connection>>>);

pub(super) struct CheckedSecondarySet {
    principal: UserPrincipal,
    expected: BrowserProfile,
    desired: BrowserProfile,
    edits_country: bool,
}

fn regional_profile(dto: BrowserRegionalProfileDto) -> BrowserProfile {
    fn choice(value: Option<BrowserRegionalChoiceDto>) -> Option<BrowserChoice<String>> {
        value.map(|item| match item {
            BrowserRegionalChoiceDto::BrowserDefault => BrowserChoice::BrowserDefault,
            BrowserRegionalChoiceDto::FollowRoute => BrowserChoice::FollowRoute,
            BrowserRegionalChoiceDto::Configured { value } => BrowserChoice::Configured(value),
        })
    }
    BrowserProfile {
        country: choice(dto.country),
        language: choice(dto.language),
        timezone: choice(dto.timezone),
        webrtc: None,
    }
}

impl CheckedIpcHandler for BrowserPolicySecondarySet {
    type Checked = CheckedSecondarySet;

    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Self::Checked, IpcError> {
        if !matches!(
            ctx.client_profile,
            IpcClientProfile::GuiInteractive | IpcClientProfile::Tui
        ) {
            return Err(error(
                IpcErrorCode::Forbidden,
                "browser policy write refused",
            ));
        }
        let principal = ctx
            .caller_principal
            .as_ref()
            .filter(|value| personal(value))
            .cloned()
            .ok_or_else(|| error(IpcErrorCode::Unauthorized, "a personal caller is required"))?;
        if !request.payload.is_object() {
            return Err(error(
                IpcErrorCode::MalformedRequest,
                "expected a browser policy update object",
            ));
        }
        let edits_country = request.payload["expected"].get("country").is_some();
        if edits_country != request.payload["desired"].get("country").is_some() {
            return Err(error(
                IpcErrorCode::MalformedRequest,
                "incomplete country update",
            ));
        }
        for key in ["expected", "desired"] {
            let Some(profile) = request
                .payload
                .get(key)
                .and_then(serde_json::Value::as_object)
            else {
                return Err(error(
                    IpcErrorCode::MalformedRequest,
                    "expected a complete regional profile",
                ));
            };
            if !profile.contains_key("language") || !profile.contains_key("timezone") {
                return Err(error(
                    IpcErrorCode::MalformedRequest,
                    "expected both regional fields",
                ));
            }
        }
        let update: BrowserPolicySecondarySetRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| {
                error(
                    IpcErrorCode::MalformedRequest,
                    "invalid browser policy update",
                )
            })?;
        let expected = regional_profile(update.expected);
        let desired = regional_profile(update.desired);
        expected.validate().map_err(|_| {
            error(
                IpcErrorCode::MalformedRequest,
                "invalid expected preference",
            )
        })?;
        desired
            .validate()
            .map_err(|_| error(IpcErrorCode::MalformedRequest, "invalid desired preference"))?;
        if (matches!(desired.language, Some(BrowserChoice::FollowRoute))
            && desired.language != expected.language)
            || (matches!(desired.timezone, Some(BrowserChoice::FollowRoute))
                && desired.timezone != expected.timezone)
            || (matches!(desired.country, Some(BrowserChoice::FollowRoute))
                && desired.country != expected.country)
        {
            return Err(error(
                IpcErrorCode::RecoveryRequired,
                "automatic selection is unavailable",
            ));
        }
        let unavailable = || error(IpcErrorCode::RecoveryRequired, "browser policy unavailable");
        let state = self.0.as_ref().ok_or_else(unavailable)?;
        let conn = state.lock().map_err(|_| unavailable())?;
        let scope = BrowserPolicyScope::Route(nrr_domain::RouteRole::Secondary);
        let current = BrowserPolicyRepository::new(&conn)
            .load(&principal, &scope)
            .map_err(|_| unavailable())?
            .unwrap_or_default();
        if current.language != expected.language
            || current.timezone != expected.timezone
            || (edits_country && current.country != expected.country)
        {
            return Err(error(
                IpcErrorCode::BusyConflict,
                "browser policy changed; reload settings",
            ));
        }
        Ok(CheckedSecondarySet {
            principal,
            expected,
            desired,
            edits_country,
        })
    }

    fn execute(
        &self,
        checked: Prechecked<Self::Checked>,
        _request: &IpcRequestEnvelope,
        _ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        let checked = checked.into_inner();
        let unavailable = || error(IpcErrorCode::RecoveryRequired, "browser policy unavailable");
        let state = self.0.as_ref().ok_or_else(unavailable)?;
        let conn = state.lock().map_err(|_| unavailable())?;
        let repo = BrowserPolicyRepository::new(&conn);
        let scope = BrowserPolicyScope::Route(nrr_domain::RouteRole::Secondary);
        let current = repo
            .load(&checked.principal, &scope)
            .map_err(|_| unavailable())?;
        let stored = current.clone().unwrap_or_default();
        if stored.language != checked.expected.language
            || stored.timezone != checked.expected.timezone
            || (checked.edits_country && stored.country != checked.expected.country)
        {
            return Err(error(
                IpcErrorCode::BusyConflict,
                "browser policy changed; reload settings",
            ));
        }
        let desired = BrowserProfile {
            country: if checked.edits_country {
                checked.desired.country
            } else {
                stored.country
            },
            language: checked.desired.language,
            timezone: checked.desired.timezone,
            webrtc: stored.webrtc,
        };
        if !repo
            .replace_if_unchanged(&checked.principal, &scope, current.as_ref(), &desired)
            .map_err(|_| unavailable())?
        {
            return Err(error(
                IpcErrorCode::BusyConflict,
                "browser policy changed; reload settings",
            ));
        }
        Ok(serde_json::json!({"saved": true}))
    }
}

impl IpcHandler for BrowserPolicyGet {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        let allowed = matches!(
            ctx.client_profile,
            IpcClientProfile::GuiInteractive | IpcClientProfile::Tui
        ) || (cfg!(any(windows, target_os = "linux"))
            && ctx.client_profile == IpcClientProfile::BrowserNative);
        if !allowed {
            return Err(error(
                IpcErrorCode::Forbidden,
                "browser policy read refused",
            ));
        }
        let principal = ctx
            .caller_principal
            .as_ref()
            .filter(|principal| personal(principal))
            .ok_or_else(|| error(IpcErrorCode::Unauthorized, "a personal caller is required"))?;
        if !request.payload.is_object() {
            return Err(error(
                IpcErrorCode::MalformedRequest,
                "expected a browser policy query object",
            ));
        }
        let query: BrowserPolicyGetRequest = serde_json::from_value(request.payload.clone())
            .map_err(|_| {
                error(
                    IpcErrorCode::MalformedRequest,
                    "invalid browser policy query",
                )
            })?;
        let (scope, source) = match query.scope {
            BrowserPolicyQueryScope::Global => {
                (BrowserPolicyScope::Global, BrowserPolicySourceDto::Global)
            }
            BrowserPolicyQueryScope::Secondary => (
                BrowserPolicyScope::Route(nrr_domain::RouteRole::Secondary),
                BrowserPolicySourceDto::Secondary,
            ),
        };
        if ctx.client_profile == IpcClientProfile::BrowserNative
            && query.scope != BrowserPolicyQueryScope::Secondary
        {
            return Err(error(
                IpcErrorCode::Forbidden,
                "browser policy scope refused",
            ));
        }
        let unavailable = || error(IpcErrorCode::RecoveryRequired, "browser policy unavailable");
        let state = self.0.as_ref().ok_or_else(unavailable)?;
        let (profile, regional_snapshot) = {
            let conn = state.lock().map_err(|_| unavailable())?;
            let profile = BrowserPolicyRepository::new(&conn)
                .load(principal, &scope)
                .map_err(|_| unavailable())?
                .unwrap_or_default();
            let snapshot = if query.scope == BrowserPolicyQueryScope::Secondary {
                IpInsightRepository::new(&conn)
                    .latest(principal)
                    .map_err(|_| unavailable())?
                    .map(snapshot_dto)
            } else {
                None
            };
            (profile, snapshot)
        };
        serde_json::to_value(BrowserPolicyGetResponse {
            version: BROWSER_POLICY_GET_VERSION,
            country: field(profile.country, source, |value| value),
            language: field(profile.language, source, |value| value),
            timezone: field(profile.timezone, source, |value| value),
            webrtc: if ctx.client_profile == IpcClientProfile::BrowserNative {
                BrowserPolicyField::Unknown
            } else {
                field(profile.webrtc, source, |value| match value {
                    BrowserWebRtcPreference::DisableNonProxiedUdp => {
                        BrowserWebRtcPreferenceDto::DisableNonProxiedUdp
                    }
                })
            },
            regional_snapshot,
        })
        .map_err(|_| error(IpcErrorCode::Internal, "encode browser policy"))
    }
}

fn snapshot_dto(snapshot: ObservationSnapshot) -> BrowserRegionalSnapshotDto {
    let ip = snapshot.observation.ip;
    BrowserRegionalSnapshotDto {
        state: if snapshot.current {
            BrowserRegionalSnapshotState::Current
        } else {
            BrowserRegionalSnapshotState::Stale
        },
        ip: ip.to_string(),
        family: if ip.is_ipv4() { 4 } else { 6 },
        generation: snapshot
            .connection_generation
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
        provider: snapshot.observation.provider,
        country: snapshot.observation.country,
        timezone: snapshot.observation.timezone,
        observed_at: snapshot.observation.observed_at,
    }
}

fn personal(principal: &UserPrincipal) -> bool {
    let stored = principal.as_stored();
    !principal.is_baseline()
        && !stored.is_empty()
        && stored != UserPrincipal::baseline().as_stored()
}

fn field<T, U>(
    value: Option<BrowserChoice<T>>,
    source: BrowserPolicySourceDto,
    encode: impl FnOnce(T) -> U,
) -> BrowserPolicyField<U> {
    match value {
        None => BrowserPolicyField::Unknown,
        Some(BrowserChoice::BrowserDefault) => BrowserPolicyField::BrowserDefault { source },
        Some(BrowserChoice::FollowRoute) => BrowserPolicyField::FollowRoute { source },
        Some(BrowserChoice::Configured(value)) => BrowserPolicyField::Configured {
            source,
            value: encode(value),
        },
    }
}

fn error(code: IpcErrorCode, message: &'static str) -> IpcError {
    IpcError {
        code,
        message: message.into(),
        diagnostics_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::IpcOperationClass;
    use nrr_domain::browser_policy::BrowserProfile;
    use nrr_shared::ipc::{IpcOperationName, IPC_PROTOCOL_VERSION};
    use nrr_storage::{
        ip_insight_observation::{IpInsightRepository, Observation},
        repository::MigrationRunner,
        SqliteMigrationRunner,
    };
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn simultaneous_secondary_writes_from_two_editors_do_not_lose_an_update() {
        let conn = Connection::open_in_memory().expect("state DB");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate state DB");
        let state = Arc::new(Mutex::new(runner.into_connection()));
        let handler = Arc::new(BrowserPolicySecondarySet(Some(state.clone())));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let workers: Vec<_> = ["en-GB", "fr-CA"].into_iter().map(|language| {
            let handler = handler.clone();
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let ctx = IpcRequestContext { client_profile: IpcClientProfile::Tui, caller_is_elevated: false, caller_principal: Some(UserPrincipal::from_linux_uid(13)), caller_pid: None };
                let request = IpcRequestEnvelope {
                    protocol_version: IPC_PROTOCOL_VERSION, request_id: language.into(), correlation_id: None,
                    operation: IpcOperationName::BrowserPolicySecondarySet,
                    operation_class: IpcOperationClass::UserScopedConfiguration, confirmation_token: None,
                    payload: json!({"expected": {"language": null, "timezone": null}, "desired": {"language": {"state": "configured", "value": language}, "timezone": null}}),
                };
                barrier.wait();
                handler.handle(&request, &ctx)
            })
        }).collect();
        let results: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().expect("editor"))
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(results.iter().filter(|result| matches!(result, Err(error) if error.code == IpcErrorCode::BusyConflict)).count(), 1);
    }

    #[test]
    fn secondary_write_rejects_stale_editor_and_preserves_webrtc_and_other_users() {
        let conn = Connection::open_in_memory().expect("state DB");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate state DB");
        let conn = runner.into_connection();
        let alice = UserPrincipal::from_linux_uid(13);
        let bob = UserPrincipal::from_linux_uid(14);
        let scope = BrowserPolicyScope::Route(nrr_domain::RouteRole::Secondary);
        BrowserPolicyRepository::new(&conn)
            .replace(
                &alice,
                &scope,
                &BrowserProfile {
                    webrtc: Some(BrowserChoice::Configured(
                        BrowserWebRtcPreference::DisableNonProxiedUdp,
                    )),
                    ..Default::default()
                },
            )
            .expect("store independent WebRTC preference");
        let state = Arc::new(Mutex::new(conn));
        let handler = BrowserPolicySecondarySet(Some(state.clone()));
        let ctx = IpcRequestContext {
            client_profile: IpcClientProfile::GuiInteractive,
            caller_is_elevated: false,
            caller_principal: Some(alice.clone()),
            caller_pid: None,
        };
        let request = IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "secondary-write".into(),
            correlation_id: None,
            operation: IpcOperationName::BrowserPolicySecondarySet,
            operation_class: IpcOperationClass::UserScopedConfiguration,
            confirmation_token: None,
            payload: json!({
                "expected": {"language": null, "timezone": null},
                "desired": {"language": {"state": "configured", "value": "fr-CA"}, "timezone": {"state": "browser-default"}}
            }),
        };
        let mut bad = request.clone();
        bad.payload["desired"]["webrtc"] = json!({"state": "browser-default"});
        assert_eq!(
            handler.handle(&bad, &ctx).expect_err("extra field").code,
            IpcErrorCode::MalformedRequest
        );
        bad = request.clone();
        bad.payload["desired"]["language"] = json!({"state": "follow-route"});
        assert_eq!(
            handler
                .handle(&bad, &ctx)
                .expect_err("automatic mode unavailable")
                .code,
            IpcErrorCode::RecoveryRequired
        );
        let mut browser_ctx = ctx.clone();
        browser_ctx.client_profile = IpcClientProfile::BrowserNative;
        assert_eq!(
            handler
                .handle(&request, &browser_ctx)
                .expect_err("browser cannot write")
                .code,
            IpcErrorCode::Forbidden
        );
        handler.handle(&request, &ctx).expect("first write");
        assert_eq!(
            handler
                .handle(&request, &ctx)
                .expect_err("stale snapshot")
                .code,
            IpcErrorCode::BusyConflict
        );
        let conn = state.lock().expect("state lock");
        let repo = BrowserPolicyRepository::new(&conn);
        let saved = repo.load(&alice, &scope).expect("read").expect("profile");
        assert_eq!(
            saved.language,
            Some(BrowserChoice::Configured("fr-CA".into()))
        );
        assert_eq!(
            saved.webrtc,
            Some(BrowserChoice::Configured(
                BrowserWebRtcPreference::DisableNonProxiedUdp
            ))
        );
        assert_eq!(repo.load(&bob, &scope).expect("other user"), None);
        assert_eq!(
            repo.load(
                &alice,
                &BrowserPolicyScope::Route(nrr_domain::RouteRole::Primary)
            )
            .expect("primary"),
            None
        );
    }

    #[test]
    fn browser_policy_read_is_personal_and_browser_profile_is_secondary_only() {
        let conn = Connection::open_in_memory().expect("state DB");
        let runner = SqliteMigrationRunner::for_state_db(conn);
        runner.run_pending_migrations().expect("migrate state DB");
        let conn = runner.into_connection();
        let alice = UserPrincipal::from_linux_uid(13);
        let bob = UserPrincipal::from_linux_uid(14);
        BrowserPolicyRepository::new(&conn)
            .replace(
                &alice,
                &BrowserPolicyScope::Global,
                &BrowserProfile {
                    language: Some(BrowserChoice::Configured("fr-CA".into())),
                    timezone: Some(BrowserChoice::BrowserDefault),
                    ..Default::default()
                },
            )
            .expect("store Alice's preferences");
        BrowserPolicyRepository::new(&conn)
            .replace(
                &alice,
                &BrowserPolicyScope::Route(nrr_domain::RouteRole::Secondary),
                &BrowserProfile {
                    language: Some(BrowserChoice::FollowRoute),
                    timezone: Some(BrowserChoice::Configured("Europe/Paris".into())),
                    ..Default::default()
                },
            )
            .expect("store Alice's secondary preferences");
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let observations = IpInsightRepository::new(&conn);
        assert!(observations
            .begin(&alice, ip, [7; 32], None)
            .expect("begin observation"));
        assert!(observations
            .commit(
                &alice,
                [7; 32],
                &Observation {
                    ip,
                    provider: "ip2location.io".into(),
                    country: Some("CY".into()),
                    timezone: Some("Asia/Nicosia".into()),
                    observed_at: 123,
                },
            )
            .expect("commit observation"));

        let handler = BrowserPolicyGet(Some(Arc::new(Mutex::new(conn))));
        let request = |payload| IpcRequestEnvelope {
            protocol_version: IPC_PROTOCOL_VERSION,
            request_id: "browser-policy-test".into(),
            correlation_id: None,
            operation: IpcOperationName::BrowserPolicyGet,
            operation_class: IpcOperationClass::ReadSnapshot,
            confirmation_token: None,
            payload,
        };
        let ctx = |caller_principal, client_profile| IpcRequestContext {
            client_profile,
            caller_is_elevated: true,
            caller_principal,
            caller_pid: None,
        };
        let from_alice = ctx(Some(alice.clone()), IpcClientProfile::GuiInteractive);
        let from_bob = ctx(Some(bob), IpcClientProfile::Tui);
        assert_eq!(
            handler
                .handle(&request(json!({"scope": "secondary"})), &from_alice)
                .expect("Alice's secondary reply"),
            json!({
                "version": 1,
                "language": {"state": "follow-route", "source": "secondary"},
                "timezone": {"state": "configured", "source": "secondary", "value": "Europe/Paris"},
                "webrtc": {"state": "unknown"},
                "regional_snapshot": {
                    "state": "current", "ip": "192.0.2.1", "family": 4,
                    "generation": "0707070707070707070707070707070707070707070707070707070707070707",
                    "provider": "ip2location.io", "country": "CY", "timezone": "Asia/Nicosia", "observed_at": 123,
                },
            })
        );
        assert_eq!(
            handler
                .handle(&request(json!({"scope": "secondary"})), &from_bob)
                .expect("Bob's secondary reply")["language"]["state"],
            "unknown"
        );
        assert_eq!(
            handler
                .handle(&request(json!({})), &from_alice)
                .expect("Alice's reply"),
            json!({
                "version": 1,
                "language": {"state": "configured", "source": "global", "value": "fr-CA"},
                "timezone": {"state": "browser-default", "source": "global"},
                "webrtc": {"state": "unknown"},
            })
        );
        assert_eq!(
            handler
                .handle(&request(json!({})), &from_bob)
                .expect("Bob's reply"),
            json!({
                "version": 1,
                "language": {"state": "unknown"},
                "timezone": {"state": "unknown"},
                "webrtc": {"state": "unknown"},
            })
        );
        for payload in [
            json!({"sid": alice.as_stored()}),
            json!({"scope": "primary"}),
            json!([]),
            json!(null),
        ] {
            assert_eq!(
                handler
                    .handle(&request(payload), &from_bob)
                    .expect_err("invalid payload")
                    .code,
                IpcErrorCode::MalformedRequest
            );
        }
        for principal in [None, Some(UserPrincipal::baseline())] {
            let no_personal_identity = ctx(principal, IpcClientProfile::GuiInteractive);
            assert_eq!(
                handler
                    .handle(&request(json!({})), &no_personal_identity)
                    .expect_err("no personal identity")
                    .code,
                IpcErrorCode::Unauthorized
            );
        }
        let browser = ctx(Some(alice), IpcClientProfile::BrowserNative);
        #[cfg(any(windows, target_os = "linux"))]
        {
            let reply = handler
                .handle(&request(json!({"scope":"secondary"})), &browser)
                .expect("personal secondary policy");
            assert_eq!(reply["webrtc"]["state"], "unknown");
        }
        assert_eq!(
            handler
                .handle(&request(json!({})), &browser)
                .expect_err("browser profile")
                .code,
            IpcErrorCode::Forbidden
        );
    }
}
