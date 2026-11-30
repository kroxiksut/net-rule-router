//! A manual HTTP path comparison, without crediting the browser with a load.

use super::*;

pub(super) struct HttpComparisonContext<'a> {
    pub sources: (Option<Ipv4Addr>, Option<Ipv4Addr>),
    pub deadline: Instant,
    pub publish_to: Option<&'a AutoRulesEngine>,
}

pub(super) enum HttpComparison {
    Primary(u16),
    Secondary(u16),
}

impl SiteChecker {
    pub(super) fn manual_http_pair(
        &self,
        sid: &str,
        site: &mut Examined,
        initial_status: Option<u16>,
        manual: &ManualSiteCheckWiring,
        context: HttpComparisonContext<'_>,
    ) -> Option<HttpComparison> {
        let (main, additional) = context.sources;
        let https = self.wiring.https.as_ref()?;
        let host = site.planned.name.as_str();
        if site.route != "primary" || !manual.eligible(sid, host, site.address) {
            return None;
        }
        let note = |reason| {
            if let Some(engine) = context.publish_to {
                engine.note_discovery(
                    sid,
                    Some(host),
                    None,
                    crate::auto_rules::DiscoveryDecision::new("probe", "not-created", reason),
                    std::time::SystemTime::now(),
                );
            }
        };
        let primary_answered = |status| {
            if (200..400).contains(&status) {
                if let Some(engine) = context.publish_to {
                    engine.withdraw_http_path_reachability(sid, host, std::time::SystemTime::now());
                }
                note("http-answered");
            } else {
                note(if status >= 500 {
                    "http-server-error"
                } else {
                    "http-client-error"
                });
            }
        };
        if site.answer == "answered" {
            if let Some(status) = initial_status {
                primary_answered(status);
            }
            return None;
        }
        // The first TLS connection and (when TLS answered) HTTP connection
        // already consumed part of the three-primary-connection allowance.
        let repeats = match site.answer {
            "https-unconfirmed" => 1,
            "silent" => 2,
            _ => return None,
        };
        let target = site.address?;
        let main = main?;
        let Some(additional) = additional else {
            note("secondary-unavailable");
            return None;
        };
        let request = http_answer::request_for(host)?;
        let permitted = || {
            !self
                .wiring
                .traffic_held
                .as_ref()
                .is_some_and(|held| held(sid))
                && manual.eligible(sid, host, Some(target))
                && self.wiring.egress.egress_source_ips(sid) == (Some(main), Some(additional))
        };
        let fetch = |source| {
            if !permitted() {
                return None;
            }
            let timeout = budget_left(context.deadline)?.min((manual.limits)(sid).timeout);
            Some(
                https
                    .fetch(target, host, source, &request, timeout)
                    .and_then(|bytes| {
                        http_answer::parse_head(&bytes).map_err(|_| HeadFailure::Untrusted)
                    }),
            )
        };
        for _ in 0..repeats {
            let answer = fetch(main)?;
            if !permitted() {
                note("probe-inconclusive");
                return None;
            }
            match answer {
                Ok(answer) => {
                    site.answer = "answered";
                    primary_answered(answer.status);
                    return Some(HttpComparison::Primary(answer.status));
                }
                Err(HeadFailure::NoAnswer) => {}
                Err(HeadFailure::Untrusted) => {
                    note("https-unconfirmed");
                    return None;
                }
                Err(HeadFailure::Unavailable) => {
                    note("probe-inconclusive");
                    return None;
                }
            }
        }
        match fetch(additional)? {
            Ok(answer) if permitted() => {
                if (200..400).contains(&answer.status) {
                    if let Some(engine) = context.publish_to {
                        engine.note_http_path_reachability(sid, host, std::time::SystemTime::now());
                    }
                } else {
                    note(if answer.status >= 500 {
                        "http-server-error"
                    } else {
                        "http-client-error"
                    });
                }
                return Some(HttpComparison::Secondary(answer.status));
            }
            Ok(answer) => note(if answer.status >= 500 {
                "http-server-error"
            } else {
                "http-client-error"
            }),
            Err(HeadFailure::NoAnswer) => note("secondary-failed"),
            Err(HeadFailure::Untrusted) => note("https-unconfirmed"),
            Err(HeadFailure::Unavailable) => note("probe-inconclusive"),
        }
        None
    }
}
