use super::*;

/// Configured policy and the authenticated caller's relationship to it. An
/// unavailable configuration is an IPC error, never an independent default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ManagedPolicyStatusResponse {
    pub enabled: bool,
    /// Canonical decimal revision, kept exact across JavaScript and JSON.
    pub revision: String,
    /// The chosen account when it is effective, or visible to an administrator.
    pub selected_owner: Option<String>,
    pub caller_is_owner: bool,
    /// Whether this build can safely change and recover the machine mode.
    pub configuration_supported: bool,
    /// This caller can explicitly save or clear a future owner while
    /// independent. This never grants permission to enable enforcement.
    #[serde(default)]
    pub owner_selection_supported: bool,
    /// Optional shortcut for the authenticated administrator. The service
    /// must still verify eligibility on an explicit selection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_candidate: Option<String>,
    /// Configuration alone cannot establish successful enforcement.
    pub enforcement_confirmed: bool,
    /// A durable transition still requires reconciliation, even if its
    /// configuration was already committed.
    #[serde(default)]
    pub recovery_required: bool,
    /// Last durable journal step. This is not evidence of live OS protection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_transition_phase: Option<ManagedPolicyTransitionPhaseDto>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManagedPolicyTransitionPhaseDto {
    Prepared,
    Guarded,
    Applying,
    Verified,
    Committed,
    Restored,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedPolicyStatusGetRequest {}

/// Complete desired configuration, conditional on the revision read in status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ManagedPolicyChangeRequest {
    pub expected_revision: String,
    pub enabled: bool,
    /// Canonical OS principal, or explicit null to clear the selection.
    #[serde(deserialize_with = "Option::deserialize")]
    pub selected_owner: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManagedPolicyChangeOutcomeDto {
    Applied,
    Unchanged,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ManagedPolicyChangeResponse {
    pub outcome: ManagedPolicyChangeOutcomeDto,
}

/// The service obtains both participants from authenticated identity and the
/// stored policy; a client cannot name either of them in its submission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ManagedPolicyRequestsSubmitRequest {
    pub expected_revision: String,
    pub address: String,
    pub desired_route: RouteRole,
    pub reason: ManagedRequestManualReasonDto,
}

/// Explicit reasons for a user-entered address. Diagnostic evidence is
/// derived by the service; it is deliberately absent from this request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManagedRequestManualReasonDto {
    ManualAccessNeeded,
    ManualWorkStudy,
    ManualUnavailable,
    ManualConnectionQuality,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ManagedPolicyRequestDto {
    pub id: String,
    pub requester: String,
    pub owner: String,
    pub owner_revision: String,
    pub address_kind: String,
    pub address: String,
    pub desired_route: RouteRole,
    pub reason: String,
    pub evidence: Option<String>,
    pub http_status: Option<u16>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub status: String,
    pub status_at_ms: i64,
    /// Advisory owner-only view of the committed book. A decision must still
    /// recheck the book and policy revisions before applying anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_preview: Option<ManagedRequestReviewPreviewDto>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ManagedRequestReviewPreviewDto {
    pub base_revision: String,
    pub action: ManagedRequestReviewActionDto,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManagedRequestReviewActionDto {
    Add,
    Move,
    AlreadyMatches,
    Conflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManagedPolicyRequestOutcomeDto {
    Queued,
    Duplicate,
    StalePolicy,
    NotAllowed,
    RequesterLimit,
    QueueFull,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ManagedPolicyRequestsSubmitResponse {
    pub outcome: ManagedPolicyRequestOutcomeDto,
    pub request: Option<ManagedPolicyRequestDto>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedPolicyRequestsListRequest {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ManagedPolicyRequestsListResponse {
    pub policy: ManagedPolicyStatusResponse,
    pub own_requests: Vec<ManagedPolicyRequestDto>,
    /// Present only for the current authenticated owner.
    pub owner_inbox: Option<Vec<ManagedPolicyRequestDto>>,
}

/// Decision on a single inbox entry, bound to the reviewed owner epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ManagedPolicyRequestsRejectRequest {
    pub request_id: String,
    pub expected_policy_revision: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManagedPolicyRequestsRejectOutcomeDto {
    Decided,
    StalePolicy,
    Busy,
    NotFound,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ManagedPolicyRequestsRejectResponse {
    pub outcome: ManagedPolicyRequestsRejectOutcomeDto,
    pub request: Option<ManagedPolicyRequestDto>,
}

/// The owner confirms the preview returned by the service. Address and route
/// are deliberately absent and are read from the stored request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ManagedPolicyRequestsApproveRequest {
    pub request_id: String,
    pub expected_policy_revision: String,
    pub reviewed_base: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManagedPolicyRequestsApproveOutcomeDto {
    Decided,
    InFlight,
    Released,
    StalePolicy,
    StaleBook,
    Busy,
    Conflict,
    NotFound,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct ManagedPolicyRequestsApproveResponse {
    pub outcome: ManagedPolicyRequestsApproveOutcomeDto,
    pub request: Option<ManagedPolicyRequestDto>,
}
