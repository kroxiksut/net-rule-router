use std::net::IpAddr;

use crate::{decision_engine_input::hostname_ace, RouteRole};

/// A choice in a profile. An absent field inherits from the next scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BrowserChoice<T> {
    BrowserDefault,
    /// Ask for a value from the selected route; no value is implied yet.
    FollowRoute,
    Configured(T),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserWebRtcPreference {
    DisableNonProxiedUdp,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BrowserProfile {
    pub country: Option<BrowserChoice<String>>,
    pub language: Option<BrowserChoice<String>>,
    pub timezone: Option<BrowserChoice<String>>,
    pub webrtc: Option<BrowserChoice<BrowserWebRtcPreference>>,
}

impl BrowserProfile {
    pub fn validate(&self) -> Result<(), &'static str> {
        if let Some(BrowserChoice::Configured(code)) = &self.country {
            if code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_uppercase()) {
                return Err("invalid country code shape");
            }
        }
        if matches!(self.webrtc, Some(BrowserChoice::FollowRoute)) {
            return Err("WebRTC cannot follow regional data");
        }
        if let Some(BrowserChoice::Configured(tag)) = &self.language {
            let mut subtags = tag.split('-');
            if tag.len() > 63
                || !subtags.next().is_some_and(|s| {
                    (1..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphabetic())
                })
                || !subtags.all(|s| {
                    (1..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
                })
            {
                return Err("invalid language tag shape");
            }
        }
        if let Some(BrowserChoice::Configured(zone)) = &self.timezone {
            if zone.len() > 127
                || !zone.split('/').all(|segment| {
                    !segment.is_empty()
                        && segment
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
                })
            {
                return Err("invalid time zone identifier shape");
            }
        }
        Ok(())
    }
}

/// An exact DNS hostname, normalized the same way as route rule input.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BrowserSite(String);

impl BrowserSite {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.len() > 1_024 {
            return None;
        }
        let host = hostname_ace(raw)?;
        if host.parse::<IpAddr>().is_ok() || host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return None;
        }
        Some(Self(host))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BrowserPolicyScope {
    Global,
    Route(RouteRole),
    Site(BrowserSite),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BrowserPolicySource {
    Global,
    Route,
    Site,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedBrowserChoice<T> {
    pub choice: BrowserChoice<T>,
    pub source: BrowserPolicySource,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ResolvedBrowserPolicy {
    pub language: Option<ResolvedBrowserChoice<String>>,
    pub timezone: Option<ResolvedBrowserChoice<String>>,
    pub webrtc: Option<ResolvedBrowserChoice<BrowserWebRtcPreference>>,
}

/// The caller supplies only profiles belonging to the same user and context.
pub fn resolve_browser_policy(
    global: BrowserProfile,
    route: Option<BrowserProfile>,
    site: Option<BrowserProfile>,
) -> ResolvedBrowserPolicy {
    let route = route.unwrap_or_default();
    let site = site.unwrap_or_default();
    ResolvedBrowserPolicy {
        language: resolve_choice(global.language, route.language, site.language),
        timezone: resolve_choice(global.timezone, route.timezone, site.timezone),
        webrtc: resolve_choice(global.webrtc, route.webrtc, site.webrtc),
    }
}

fn resolve_choice<T>(
    global: Option<BrowserChoice<T>>,
    route: Option<BrowserChoice<T>>,
    site: Option<BrowserChoice<T>>,
) -> Option<ResolvedBrowserChoice<T>> {
    [
        (site, BrowserPolicySource::Site),
        (route, BrowserPolicySource::Route),
        (global, BrowserPolicySource::Global),
    ]
    .into_iter()
    .find_map(|(choice, source)| choice.map(|choice| ResolvedBrowserChoice { choice, source }))
}
