use serde::{Deserialize, Serialize};

pub const BROWSER_POLICY_GET_VERSION: u32 = 1;
pub const BROWSER_SITE_RULE_LIMIT: usize = 512;

/// Wire spelling used by URL.hostname after removing a trailing dot. No
/// paths, query strings, ports, credentials, or raw Unicode cross IPC.
pub fn valid_browser_hostname(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'-' | b'_')
                })
        })
}

/// A query for the authenticated caller's own browser preferences.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserPolicyGetRequest {
    #[serde(default)]
    pub scope: BrowserPolicyQueryScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserPolicyQueryScope {
    #[default]
    Global,
    Secondary,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BrowserPolicyGetResponse {
    pub version: u32,
    #[serde(default, skip_serializing_if = "BrowserPolicyField::is_unknown")]
    pub country: BrowserPolicyField<String>,
    pub language: BrowserPolicyField<String>,
    pub timezone: BrowserPolicyField<String>,
    pub webrtc: BrowserPolicyField<BrowserWebRtcPreferenceDto>,
    /// The latest service-owned regional observation for the selected route.
    /// This is informational only; it is not a browser setting and does not
    /// attest to every request taking that route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regional_snapshot: Option<BrowserRegionalSnapshotDto>,
    /// An informational domain-rule list, separate from the regional profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_rules: Option<BrowserSiteRulesDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_decision: Option<BrowserSiteDecision>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserSiteDecision {
    Primary,
    Secondary,
    Unknown,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BrowserSiteRulesDto {
    pub revision: Option<String>,
    /// Present only when the domain list completely models the configured
    /// role selection and the additional connection is bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_route: Option<crate::RouteRole>,
    /// True only when the explicit domain matches are authoritative despite
    /// omitted address routes. It conveys no default for unmatched names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explicit_domains: Option<bool>,
    /// One exact-name decision per secondary entry, in the same revision and
    /// order. A suffix entry refers only to the apex here, never its children.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secondary_decisions: Option<Vec<BrowserSiteDecision>>,
    pub primary: Vec<BrowserSiteRuleDto>,
    pub secondary: Vec<BrowserSiteRuleDto>,
    /// Enabled rules outside this projection's scope or size limit.
    pub omitted: u32,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum BrowserSiteRuleDto {
    Exact { host: String },
    Suffix { host: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserRegionalSnapshotState {
    Current,
    Stale,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserRegionalSnapshotDto {
    pub state: BrowserRegionalSnapshotState,
    pub ip: String,
    pub family: u8,
    pub generation: String,
    pub provider: String,
    pub country: Option<String>,
    pub timezone: Option<String>,
    pub observed_at: i64,
}

/// A stored NRR preference. It cannot attest to browser capabilities or state.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum BrowserPolicyField<T> {
    Unknown,
    FollowRoute {
        source: BrowserPolicySourceDto,
    },
    BrowserDefault {
        source: BrowserPolicySourceDto,
    },
    Configured {
        source: BrowserPolicySourceDto,
        value: T,
    },
}

// An unknown field has no value and can default regardless of T.
#[allow(clippy::derivable_impls)]
impl<T> Default for BrowserPolicyField<T> {
    fn default() -> Self {
        Self::Unknown
    }
}

impl<T> BrowserPolicyField<T> {
    fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserPolicySourceDto {
    Global,
    Secondary,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserWebRtcPreferenceDto {
    DisableNonProxiedUdp,
}

/// A caller-owned regional preference, distinct from a computed value.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case", deny_unknown_fields)]
pub enum BrowserRegionalChoiceDto {
    BrowserDefault,
    FollowRoute,
    Configured { value: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserRegionalProfileDto {
    #[serde(default)]
    pub country: Option<BrowserRegionalChoiceDto>,
    pub language: Option<BrowserRegionalChoiceDto>,
    pub timezone: Option<BrowserRegionalChoiceDto>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserPolicySecondarySetRequest {
    pub expected: BrowserRegionalProfileDto,
    pub desired: BrowserRegionalProfileDto,
}
