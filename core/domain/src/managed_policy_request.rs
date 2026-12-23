//! Review-only requests from a managed user to the selected policy owner.
//! These records express the user's intent; they cannot become rule matches.

use std::net::IpAddr;

use crate::user_principal::UserPrincipal;
use crate::validation::{canonical_host_name, canonical_ip_address, HostNameKind};
use crate::{RouteRole, RuleId};

/// Input bound before IDNA conversion; the canonical hostname bound is the
/// rule validator's existing DNS limit.
pub const MAX_REQUEST_ADDRESS_INPUT_BYTES: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ManagedRequestAddressKind {
    Host,
    Ip,
}

impl ManagedRequestAddressKind {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Ip => "ip",
        }
    }
}

/// A single exact hostname or IP address, with no URL path, query, wildcard,
/// or browsing context. The same canonicalization used by rules deduplicates
/// equivalent names and IP spellings in the review queue.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ManagedRequestAddress {
    kind: ManagedRequestAddressKind,
    value: String,
}

impl ManagedRequestAddress {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.len() > MAX_REQUEST_ADDRESS_INPUT_BYTES {
            return None;
        }
        let value = raw.trim();
        let rule_id = RuleId(String::new());
        if value.parse::<IpAddr>().is_ok() {
            let ip = canonical_ip_address(value, &rule_id, &mut Vec::new()).ok()?;
            return Some(Self {
                kind: ManagedRequestAddressKind::Ip,
                value: ip.to_string(),
            });
        }
        let host =
            canonical_host_name(HostNameKind::Domain, value, &rule_id, &mut Vec::new()).ok()?;
        Some(Self {
            kind: ManagedRequestAddressKind::Host,
            value: host,
        })
    }

    pub const fn kind(&self) -> ManagedRequestAddressKind {
        self.kind
    }

    pub fn value(&self) -> &str {
        &self.value
    }
}

/// A reason selected by the requester. These are assertions by the user, not
/// diagnostic observations; no arbitrary text or browsing history is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedRequestManualReason {
    AccessNeeded,
    WorkOrStudy,
    Unavailable,
    ConnectionQuality,
}

impl ManagedRequestManualReason {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::AccessNeeded => "manual-access-needed",
            Self::WorkOrStudy => "manual-work-study",
            Self::Unavailable => "manual-unavailable",
            Self::ConnectionQuality => "manual-connection-quality",
        }
    }

    pub fn from_slug(value: &str) -> Option<Self> {
        match value {
            "manual-access-needed" => Some(Self::AccessNeeded),
            "manual-work-study" => Some(Self::WorkOrStudy),
            "manual-unavailable" => Some(Self::Unavailable),
            "manual-connection-quality" => Some(Self::ConnectionQuality),
            _ => None,
        }
    }
}

/// Minimal, scoped diagnostic evidence about the requested address. A service
/// connection or verified HTTP response is evidence of that probe only; it
/// does not prove that the user's entire site or browser session works.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedRequestDiagnosticEvidence {
    UnverifiedHypothesis,
    CurrentRouteNoAnswer,
    AlternateTransportAnswered,
    AlternateVerifiedHttp { status: u16 },
}

impl ManagedRequestDiagnosticEvidence {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::UnverifiedHypothesis => "unverified-hypothesis",
            Self::CurrentRouteNoAnswer => "current-route-no-answer",
            Self::AlternateTransportAnswered => "alternate-transport-answered",
            Self::AlternateVerifiedHttp { .. } => "alternate-verified-http",
        }
    }

    pub const fn http_status(self) -> Option<u16> {
        match self {
            Self::AlternateVerifiedHttp { status } => Some(status),
            _ => None,
        }
    }

    pub fn from_parts(value: &str, status: Option<u16>) -> Option<Self> {
        match (value, status) {
            ("unverified-hypothesis", None) => Some(Self::UnverifiedHypothesis),
            ("current-route-no-answer", None) => Some(Self::CurrentRouteNoAnswer),
            ("alternate-transport-answered", None) => Some(Self::AlternateTransportAnswered),
            ("alternate-verified-http", Some(status @ 100..=599)) => {
                Some(Self::AlternateVerifiedHttp { status })
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedRequestReason {
    Manual(ManagedRequestManualReason),
    SiteUnavailable(ManagedRequestDiagnosticEvidence),
}

impl ManagedRequestReason {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Manual(reason) => reason.slug(),
            Self::SiteUnavailable(_) => "diagnostic-site-unavailable",
        }
    }

    pub const fn evidence(self) -> Option<ManagedRequestDiagnosticEvidence> {
        match self {
            Self::Manual(_) => None,
            Self::SiteUnavailable(evidence) => Some(evidence),
        }
    }

    pub fn from_parts(reason: &str, evidence: &str, status: Option<u16>) -> Option<Self> {
        if reason == "diagnostic-site-unavailable" {
            return ManagedRequestDiagnosticEvidence::from_parts(evidence, status)
                .map(Self::SiteUnavailable);
        }
        if evidence != "none" || status.is_some() {
            return None;
        }
        ManagedRequestManualReason::from_slug(reason).map(Self::Manual)
    }
}

/// The requester's intent, without any claimed requester or recipient identity.
/// The service supplies those from its authenticated caller and active policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedRequestDraft {
    address: ManagedRequestAddress,
    desired_route: RouteRole,
    reason: ManagedRequestReason,
}

impl ManagedRequestDraft {
    pub fn new(
        address: ManagedRequestAddress,
        desired_route: RouteRole,
        reason: ManagedRequestReason,
    ) -> Option<Self> {
        if let Some(status) = reason.evidence().and_then(|e| e.http_status()) {
            if !(100..=599).contains(&status) {
                return None;
            }
        }
        Some(Self {
            address,
            desired_route,
            reason,
        })
    }

    pub const fn address(&self) -> &ManagedRequestAddress {
        &self.address
    }

    pub const fn desired_route(&self) -> RouteRole {
        self.desired_route
    }

    pub const fn reason(&self) -> ManagedRequestReason {
        self.reason
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManagedRequestStatus {
    Pending,
    Accepted,
    Rejected,
    Expired,
    OwnerChanged,
}

impl ManagedRequestStatus {
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::OwnerChanged => "owner-changed",
        }
    }

    pub fn from_slug(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "accepted" => Some(Self::Accepted),
            "rejected" => Some(Self::Rejected),
            "expired" => Some(Self::Expired),
            "owner-changed" => Some(Self::OwnerChanged),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedPolicyRequest {
    pub id: i64,
    pub requester: UserPrincipal,
    pub owner: UserPrincipal,
    /// Binding to the active managed-policy revision, distinct from the
    /// owner's rule-book revision used when a later decision applies a rule.
    pub owner_revision: u64,
    pub draft: ManagedRequestDraft,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub status: ManagedRequestStatus,
    pub status_at_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_request_address_is_canonical_and_refuses_urls_and_wildcards() {
        let host = ManagedRequestAddress::parse(" ExAmPle.test. ").expect("host");
        assert_eq!(host.kind(), ManagedRequestAddressKind::Host);
        assert_eq!(host.value(), "example.test");
        let ip = ManagedRequestAddress::parse("::ffff:192.0.2.1").expect("IP");
        assert_eq!(ip.kind(), ManagedRequestAddressKind::Ip);
        assert_eq!(ip.value(), "192.0.2.1");
        for invalid in [
            "https://site.test/path?secret=token",
            "site.test/path",
            "*.site.test",
            "192.0.2.0/24",
        ] {
            assert!(ManagedRequestAddress::parse(invalid).is_none());
        }
        assert!(
            ManagedRequestAddress::parse(&"a".repeat(MAX_REQUEST_ADDRESS_INPUT_BYTES + 1))
                .is_none()
        );
    }

    #[test]
    fn managed_request_evidence_cannot_turn_unverified_probes_into_http_results() {
        assert!(ManagedRequestReason::from_parts(
            "manual-access-needed",
            "alternate-verified-http",
            Some(200)
        )
        .is_none());
        assert!(ManagedRequestReason::from_parts(
            "diagnostic-site-unavailable",
            "alternate-verified-http",
            None
        )
        .is_none());
        assert!(ManagedRequestReason::from_parts(
            "diagnostic-site-unavailable",
            "unverified-hypothesis",
            Some(200)
        )
        .is_none());
        let address = ManagedRequestAddress::parse("site.test").expect("address");
        let reason = ManagedRequestReason::SiteUnavailable(
            ManagedRequestDiagnosticEvidence::AlternateVerifiedHttp { status: 503 },
        );
        let draft = ManagedRequestDraft::new(address.clone(), RouteRole::Secondary, reason)
            .expect("HTTP response");
        assert_eq!(draft.reason(), reason);
        assert!(ManagedRequestDraft::new(
            address,
            RouteRole::Primary,
            ManagedRequestReason::SiteUnavailable(
                ManagedRequestDiagnosticEvidence::AlternateVerifiedHttp { status: 999 }
            )
        )
        .is_none());
    }
}
