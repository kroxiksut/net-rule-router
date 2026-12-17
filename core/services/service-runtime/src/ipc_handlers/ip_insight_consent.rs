//! Authenticated per-user source choices. No network request is made here.
use crate::ipc::{
    CheckedIpcHandler, HandlerOutcome, IpcError, IpcErrorCode, IpcHandler, IpcRequestContext,
    IpcRequestEnvelope, Prechecked,
};
use nrr_domain::user_principal::UserPrincipal;
use nrr_shared::ipc::IpcClientProfile;
use nrr_shared::ipc_payloads::{
    IpInsightConsentGetRequest, IpInsightConsentResponse, IpInsightConsentSetRequest,
};
use nrr_storage::ip_insight_consent::{SourceConsent, SourceConsentRepository};
use rusqlite::Connection;
use std::sync::{Arc, Mutex};

/// Verifies an explicit user choice bound to this peer, source and revision.
/// A client profile or UID/SID alone cannot satisfy this check.
pub type IpInsightConsentVerifier =
    dyn Fn(&IpcRequestContext, &str, &str) -> bool + Send + Sync;

#[derive(Clone)]
pub(super) struct ConsentHandler {
    pub db: Option<Arc<Mutex<Connection>>>,
    pub verifier: Option<Arc<IpInsightConsentVerifier>>,
}

pub(super) struct Get(pub ConsentHandler);
pub(super) struct Set(pub ConsentHandler);
pub(super) struct Prepare(pub ConsentHandler);
pub(super) struct Checked {
    principal: UserPrincipal,
    provider: String,
    expected: String,
    allowed: bool,
}
pub(super) struct Prepared {
    principal: UserPrincipal,
    provider: String,
}

fn error(code: IpcErrorCode, message: &'static str) -> IpcError {
    IpcError {
        code,
        message: message.into(),
        diagnostics_id: None,
    }
}
fn principal(ctx: &IpcRequestContext) -> Result<UserPrincipal, IpcError> {
    if !matches!(
        ctx.client_profile,
        IpcClientProfile::GuiInteractive | IpcClientProfile::Tui
    ) {
        return Err(error(IpcErrorCode::Forbidden, "consent operation refused"));
    }
    ctx.caller_principal
        .as_ref()
        .filter(|p| !p.is_baseline() && !p.as_stored().is_empty())
        .cloned()
        .ok_or_else(|| error(IpcErrorCode::Unauthorized, "a personal caller is required"))
}
fn source(provider: &str) -> Result<(), IpcError> {
    if provider == "ip2location.io" {
        Ok(())
    } else {
        Err(error(IpcErrorCode::MalformedRequest, "unknown source"))
    }
}
fn unavailable() -> IpcError {
    error(IpcErrorCode::RecoveryRequired, "source consent unavailable")
}
fn fresh_revision() -> Result<String, IpcError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| unavailable())?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl ConsentHandler {
    fn response(&self, choice: SourceConsent) -> HandlerOutcome {
        serde_json::to_value(IpInsightConsentResponse {
            revision: choice.revision,
            allowed: choice.allowed,
            grant_available: self.verifier.is_some(),
            lookup_available: false,
        })
        .map_err(|_| unavailable())
    }
}

impl IpcHandler for Get {
    fn handle(&self, request: &IpcRequestEnvelope, ctx: &IpcRequestContext) -> HandlerOutcome {
        let principal = principal(ctx)?;
        let query: IpInsightConsentGetRequest = serde_json::from_value(request.payload.clone())
            .map_err(|_| error(IpcErrorCode::MalformedRequest, "invalid consent query"))?;
        source(&query.provider)?;
        let db = self
            .0
            .db
            .as_ref()
            .ok_or_else(unavailable)?
            .lock()
            .map_err(|_| unavailable())?;
        let value = SourceConsentRepository::new(&db)
            .load(&principal, &query.provider)
            .map_err(|_| unavailable())?;
        self.0.response(value)
    }
}

impl CheckedIpcHandler for Set {
    type Checked = Checked;
    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Checked, IpcError> {
        let principal = principal(ctx)?;
        let update: IpInsightConsentSetRequest = serde_json::from_value(request.payload.clone())
            .map_err(|_| error(IpcErrorCode::MalformedRequest, "invalid consent update"))?;
        source(&update.provider)?;
        if update.expected_revision.len() != 64
            || !update
                .expected_revision
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(error(
                IpcErrorCode::MalformedRequest,
                "invalid consent revision",
            ));
        }
        let current = {
            let db = self
                .0
                .db
                .as_ref()
                .ok_or_else(unavailable)?
                .lock()
                .map_err(|_| unavailable())?;
            SourceConsentRepository::new(&db)
                .load(&principal, &update.provider)
                .map_err(|_| unavailable())?
        };
        if current.revision.as_deref() != Some(update.expected_revision.as_str()) {
            return Err(error(
                IpcErrorCode::BusyConflict,
                "consent changed; reload settings",
            ));
        }
        // A personal caller may withdraw consent even when interactive grants
        // are unavailable. A grant needs affirmative evidence from the service.
        if update.allowed
            && !self
                .0
                .verifier
                .as_ref()
                .is_some_and(|verify| verify(ctx, &update.provider, &update.expected_revision))
        {
            return Err(error(
                IpcErrorCode::Forbidden,
                "verified interactive consent is required",
            ));
        }
        Ok(Checked {
            principal,
            provider: update.provider,
            expected: update.expected_revision,
            allowed: update.allowed,
        })
    }
    fn execute(
        &self,
        checked: Prechecked<Checked>,
        _request: &IpcRequestEnvelope,
        _ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        let checked = checked.into_inner();
        let db = self
            .0
            .db
            .as_ref()
            .ok_or_else(unavailable)?
            .lock()
            .map_err(|_| unavailable())?;
        let next = fresh_revision()?;
        if !SourceConsentRepository::new(&db)
            .replace(
                &checked.principal,
                &checked.provider,
                &checked.expected,
                &next,
                checked.allowed,
            )
            .map_err(|_| unavailable())?
        {
            return Err(error(
                IpcErrorCode::BusyConflict,
                "consent changed; reload settings",
            ));
        }
        self.0.response(SourceConsent {
            revision: Some(next),
            allowed: checked.allowed,
        })
    }
}

impl CheckedIpcHandler for Prepare {
    type Checked = Prepared;
    fn precheck(
        &self,
        request: &IpcRequestEnvelope,
        ctx: &IpcRequestContext,
    ) -> Result<Prepared, IpcError> {
        let principal = principal(ctx)?;
        let query: IpInsightConsentGetRequest = serde_json::from_value(request.payload.clone())
            .map_err(|_| error(IpcErrorCode::MalformedRequest, "invalid consent query"))?;
        source(&query.provider)?;
        if self.0.db.is_none() {
            return Err(unavailable());
        }
        Ok(Prepared {
            principal,
            provider: query.provider,
        })
    }
    fn execute(
        &self,
        checked: Prechecked<Prepared>,
        _request: &IpcRequestEnvelope,
        _ctx: &IpcRequestContext,
    ) -> HandlerOutcome {
        let checked = checked.into_inner();
        let db = self
            .0
            .db
            .as_ref()
            .ok_or_else(unavailable)?
            .lock()
            .map_err(|_| unavailable())?;
        let revision = fresh_revision()?;
        if !SourceConsentRepository::new(&db)
            .prepare(&checked.principal, &checked.provider, &revision)
            .map_err(|_| unavailable())?
        {
            return Err(error(
                IpcErrorCode::BusyConflict,
                "consent changed; reload settings",
            ));
        }
        self.0.response(SourceConsent {
            revision: Some(revision),
            allowed: false,
        })
    }
}
