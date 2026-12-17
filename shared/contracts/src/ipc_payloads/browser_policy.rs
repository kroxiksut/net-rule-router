use serde::{Deserialize, Serialize};

pub const BROWSER_POLICY_GET_VERSION: u32 = 1;

/// A query for the authenticated caller's own browser preferences.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserPolicyGetRequest {
    #[serde(default)]
    pub scope: BrowserPolicyQueryScope,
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
