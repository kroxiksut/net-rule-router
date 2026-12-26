//! Bounded edits to a caller's reviewed rule book. The caller still submits the
//! resulting book through the normal mutation gates and revision check.

use nrr_shared::ipc_payloads::{
    CtlRuleAction, CtlRuleMatchType, CtlRuleType, CtlRulesPreviewRequest,
};
use nrr_shared::rules_json::{
    AddressMatchDto, AppMatchDto, AppPatternDto, CanonicalRulesJsonV1, RuleAction, RuleDto,
};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EditError {
    Invalid,
    Conflict,
    Protected,
}

fn text_ok(value: &str, limit: usize) -> bool {
    !value.trim().is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
}

fn supports_verify(rule: &RuleDto) -> bool {
    matches!(
        rule.address_match,
        Some(
            AddressMatchDto::ExactFqdn { .. }
                | AddressMatchDto::SuffixDomain { .. }
                | AddressMatchDto::ExactIpv4 { .. }
        )
    )
}

fn match_rule(kind: CtlRuleMatchType, value: &str) -> Option<RuleDto> {
    use nrr_domain::canonical::CanonicalAppPattern;
    use nrr_domain::rules_file::HostPlatform;
    use nrr_domain::AddressMatch;
    use std::net::IpAddr;

    if !text_ok(value, 4096)
        || nrr_domain::rule_value_validation::validate_rule_value(kind.slug(), value).is_error()
    {
        return None;
    }
    let value = value.trim();
    let mut rule = RuleDto {
        id: "ctl-candidate".to_owned(),
        enabled: true,
        address_match: None,
        app_match: None,
        comment: String::new(),
        action: RuleAction::Route,
        origin: None,
    };
    rule.address_match = match kind {
        CtlRuleMatchType::Domain => Some(match AddressMatch::from_domain_value(value) {
            AddressMatch::ExactFqdn(value) => AddressMatchDto::ExactFqdn { value },
            AddressMatch::SuffixDomain(suffix) => AddressMatchDto::SuffixDomain { suffix },
            AddressMatch::AnyZoneDomain(base) => AddressMatchDto::AnyZoneDomain { base },
            _ => return None,
        }),
        CtlRuleMatchType::Zone => Some(AddressMatchDto::Zone {
            name: value.to_owned(),
        }),
        CtlRuleMatchType::ExactIp => Some(match value.parse::<IpAddr>().ok()? {
            IpAddr::V4(address) => AddressMatchDto::ExactIpv4 {
                address: address.to_string(),
            },
            IpAddr::V6(address) => AddressMatchDto::ExactIpv6 {
                address: address.to_string(),
            },
        }),
        CtlRuleMatchType::Subnet => Some(AddressMatchDto::Subnet {
            network: value.to_owned(),
        }),
        CtlRuleMatchType::IpRange => {
            let (first, last) = value.split_once('-')?;
            Some(AddressMatchDto::IpRange {
                first: first.trim().parse::<IpAddr>().ok()?.to_string(),
                last: last.trim().parse::<IpAddr>().ok()?.to_string(),
            })
        }
        CtlRuleMatchType::Application => {
            // Automation cannot request protection overrides or process-tree flags.
            if nrr_shared::preset_parser::without_rule_flags(value) != value {
                return None;
            }
            let pattern = match nrr_domain::protected_places::canonical_app_value(
                value,
                HostPlatform::compiled(),
            )? {
                CanonicalAppPattern::Exact(value) => AppPatternDto::Exact { value },
                CanonicalAppPattern::Glob(value) => AppPatternDto::Glob { value },
                CanonicalAppPattern::Path(value) => AppPatternDto::Path {
                    value: value.as_str().to_owned(),
                },
            };
            rule.app_match = Some(AppMatchDto {
                pattern,
                include_child_processes: false,
                override_requested: false,
            });
            None
        }
    };
    // The domain codec is the authority for canonical network and host spellings.
    let candidate = CanonicalRulesJsonV1 {
        schema_version: nrr_shared::rules_json::RULES_JSON_SCHEMA_VERSION,
        primary: vec![rule],
        secondary: Vec::new(),
    };
    let decoded = nrr_domain::rules_json_codec::decode(candidate, HostPlatform::compiled()).ok()?;
    if !decoded.inactive.is_empty() || !decoded.unrecognized.is_empty() {
        return None;
    }
    nrr_domain::rules_json_codec::encode(&decoded)
        .primary
        .into_iter()
        .next()
}

/// Apply only after validating the complete request and identifying a unique
/// rule. Failures leave the original book untouched.
pub(super) fn apply(
    book: &mut CanonicalRulesJsonV1,
    input: &CtlRulesPreviewRequest,
) -> Result<(String, Option<String>), EditError> {
    if input.base_revision.len() > 64 || input.base_revision.chars().any(char::is_control) {
        return Err(EditError::Invalid);
    }
    let metadata_valid = match input.rule_type {
        CtlRuleType::SetAction => input.action.is_some() && input.comment.is_none(),
        CtlRuleType::SetComment => {
            input.action.is_none()
                && input.comment.as_ref().is_some_and(|comment| {
                    comment.len() <= 512 && !comment.chars().any(char::is_control)
                })
        }
        _ => input.action.is_none() && input.comment.is_none(),
    };
    if !metadata_valid {
        return Err(EditError::Invalid);
    }
    let adding = matches!(input.rule_type, CtlRuleType::Domain | CtlRuleType::Add);
    if !adding && input.base_revision.is_empty() {
        return Err(EditError::Invalid);
    }
    let (kind, match_value) = match input.rule_type {
        CtlRuleType::Domain
            if text_ok(&input.value, 253)
                && input.match_type.is_none()
                && input.match_value.is_none() =>
        {
            let value = nrr_domain::rule_value_validation::normalize_network_domain(&input.value)
                .ok_or(EditError::Invalid)?;
            (Some(CtlRuleMatchType::Domain), Some(value))
        }
        CtlRuleType::Add if input.match_value.is_none() => (
            Some(input.match_type.ok_or(EditError::Invalid)?),
            Some(input.value.clone()),
        ),
        CtlRuleType::Edit if text_ok(&input.value, 253) => (
            Some(input.match_type.ok_or(EditError::Invalid)?),
            Some(input.match_value.clone().ok_or(EditError::Invalid)?),
        ),
        CtlRuleType::Delete
        | CtlRuleType::Enable
        | CtlRuleType::Disable
        | CtlRuleType::SetAction
        | CtlRuleType::SetComment
            if text_ok(&input.value, 253)
                && input.match_type.is_none()
                && input.match_value.is_none() =>
        {
            (None, None)
        }
        _ => return Err(EditError::Invalid),
    };
    let candidate = match (kind, match_value.as_deref()) {
        (Some(kind), Some(value)) => Some(match_rule(kind, value).ok_or(EditError::Invalid)?),
        (None, None) => None,
        _ => return Err(EditError::Invalid),
    };
    let existing_ids: std::collections::HashSet<String> = book
        .primary
        .iter()
        .chain(&book.secondary)
        .map(|rule| rule.id.clone())
        .collect();
    let rules = match input.route {
        nrr_shared::RouteRole::Primary => &mut book.primary,
        nrr_shared::RouteRole::Secondary => &mut book.secondary,
    };
    if adding {
        let mut rule = candidate.ok_or(EditError::Invalid)?;
        let value = match_value.ok_or(EditError::Invalid)?;
        let digest_input = if input.rule_type == CtlRuleType::Domain {
            format!("{:?}:{value}", input.route)
        } else {
            format!("{:?}:{:?}:{value}", input.route, kind)
        };
        let digest = format!("{:x}", Sha256::digest(digest_input.as_bytes()));
        rule.id = format!("ctl-{}", &digest[..24]);
        if existing_ids.contains(&rule.id)
            || rules.iter().any(|existing| {
                existing.address_match == rule.address_match
                    && existing.app_match == rule.app_match
                    && existing.action == rule.action
            })
        {
            return Err(EditError::Conflict);
        }
        rules.push(rule);
        return Ok((value.clone(), kind.map(|_| value)));
    }
    let mut matches = rules
        .iter()
        .enumerate()
        .filter(|(_, rule)| rule.id == input.value);
    let (index, existing) = matches.next().ok_or(EditError::Conflict)?;
    if matches.next().is_some() {
        return Err(EditError::Conflict);
    }
    if existing
        .app_match
        .as_ref()
        .is_some_and(|app| app.override_requested)
    {
        return Err(EditError::Protected);
    }
    if input.rule_type == CtlRuleType::Edit
        && existing.address_match.is_some()
        && existing.app_match.is_some()
    {
        // Replacing a compound match could broaden its scope.
        return Err(EditError::Protected);
    }
    if input.rule_type == CtlRuleType::Edit {
        let candidate = candidate.as_ref().ok_or(EditError::Invalid)?;
        if existing.action == RuleAction::VerifyPrimary && !supports_verify(candidate) {
            return Err(EditError::Invalid);
        }
        if rules.iter().enumerate().any(|(other_index, other)| {
            other_index != index
                && other.address_match == candidate.address_match
                && other.app_match == candidate.app_match
                && other.action == existing.action
        }) {
            return Err(EditError::Conflict);
        }
        if existing
            .app_match
            .as_ref()
            .is_some_and(|app| app.include_child_processes)
            && candidate.app_match.is_none()
        {
            return Err(EditError::Protected);
        }
    }
    let rule = rules.get_mut(index).ok_or(EditError::Conflict)?;
    match input.rule_type {
        CtlRuleType::Delete => {
            rules.remove(index);
        }
        CtlRuleType::Enable | CtlRuleType::Disable => {
            let enabled = input.rule_type == CtlRuleType::Enable;
            if rule.enabled == enabled {
                return Err(EditError::Conflict);
            }
            rule.enabled = enabled;
        }
        CtlRuleType::Edit => {
            let mut candidate = candidate.ok_or(EditError::Invalid)?;
            if let (Some(old), Some(new)) = (&rule.app_match, &mut candidate.app_match) {
                new.include_child_processes = old.include_child_processes;
            }
            if rule.address_match == candidate.address_match
                && rule.app_match == candidate.app_match
            {
                return Err(EditError::Conflict);
            }
            rule.address_match = candidate.address_match;
            rule.app_match = candidate.app_match;
        }
        CtlRuleType::SetAction => {
            let action = match input.action.ok_or(EditError::Invalid)? {
                CtlRuleAction::Route => RuleAction::Route,
                CtlRuleAction::Block => RuleAction::Block,
                CtlRuleAction::VerifyPrimary => RuleAction::VerifyPrimary,
            };
            if action == RuleAction::VerifyPrimary && !supports_verify(rule) {
                return Err(EditError::Invalid);
            }
            if rule.action == action {
                return Err(EditError::Conflict);
            }
            rule.action = action;
        }
        CtlRuleType::SetComment => {
            let comment = input.comment.as_ref().ok_or(EditError::Invalid)?;
            if rule.comment == *comment {
                return Err(EditError::Conflict);
            }
            rule.comment.clone_from(comment);
        }
        _ => return Err(EditError::Invalid),
    }
    Ok((input.value.clone(), match_value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_shared::RouteRole;

    fn book() -> CanonicalRulesJsonV1 {
        CanonicalRulesJsonV1 {
            schema_version: 1,
            primary: Vec::new(),
            secondary: Vec::new(),
        }
    }

    fn request(op: CtlRuleType, value: &str) -> CtlRulesPreviewRequest {
        CtlRulesPreviewRequest {
            route: RouteRole::Primary,
            rule_type: op,
            value: value.to_owned(),
            base_revision: "rev-1".to_owned(),
            match_type: None,
            match_value: None,
            action: None,
            comment: None,
        }
    }

    #[test]
    fn rule_changes_preserve_other_rules_and_reject_replays() {
        let mut book = book();
        let mut add = request(CtlRuleType::Add, "*.example.org");
        add.match_type = Some(CtlRuleMatchType::Domain);
        assert!(apply(&mut book, &add).is_ok());
        let id = book.primary[0].id.clone();
        let original = book.clone();
        assert_eq!(apply(&mut book, &add), Err(EditError::Conflict));
        assert_eq!(book, original);

        let disable = request(CtlRuleType::Disable, &id);
        assert!(apply(&mut book, &disable).is_ok());
        assert!(!book.primary[0].enabled);
        let disabled = book.clone();
        assert_eq!(apply(&mut book, &disable), Err(EditError::Conflict));
        assert_eq!(book, disabled);
        assert!(apply(&mut book, &request(CtlRuleType::Enable, &id)).is_ok());

        let mut edit = request(CtlRuleType::Edit, &id);
        edit.match_type = Some(CtlRuleMatchType::ExactIp);
        edit.match_value = Some("192.0.2.1".to_owned());
        assert!(apply(&mut book, &edit).is_ok());
        assert_eq!(book.primary[0].id, id);
        assert_eq!(
            book.primary[0].address_match,
            Some(AddressMatchDto::ExactIpv4 {
                address: "192.0.2.1".to_owned(),
            })
        );
        let mut action = request(CtlRuleType::SetAction, &id);
        action.action = Some(CtlRuleAction::Block);
        assert!(apply(&mut book, &action).is_ok());
        assert_eq!(book.primary[0].action, RuleAction::Block);
        assert_eq!(apply(&mut book, &action), Err(EditError::Conflict));
        let mut comment = request(CtlRuleType::SetComment, &id);
        comment.comment = Some("test rule".to_owned());
        assert!(apply(&mut book, &comment).is_ok());
        assert_eq!(book.primary[0].comment, "test rule");
        comment.comment = Some("invalid\ncomment".to_owned());
        let before = book.clone();
        assert_eq!(apply(&mut book, &comment), Err(EditError::Invalid));
        assert_eq!(book, before);
        let mut wrong_route = request(CtlRuleType::Delete, &id);
        wrong_route.route = RouteRole::Secondary;
        assert_eq!(apply(&mut book, &wrong_route), Err(EditError::Conflict));
        assert!(apply(&mut book, &request(CtlRuleType::Delete, &id)).is_ok());
        assert!(book.primary.is_empty());
    }

    #[test]
    fn malformed_or_protected_rule_changes_leave_the_book_untouched() {
        let mut book = book();
        let mut add = request(CtlRuleType::Add, "example.org");
        add.match_type = Some(CtlRuleMatchType::Domain);
        add.match_value = Some("unexpected".to_owned());
        assert_eq!(apply(&mut book, &add), Err(EditError::Invalid));
        assert!(book.primary.is_empty());
        add.match_value = None;
        assert!(apply(&mut book, &add).is_ok());
        let id = book.primary[0].id.clone();
        book.primary[0].app_match = Some(AppMatchDto {
            pattern: AppPatternDto::Exact {
                value: "system".to_owned(),
            },
            include_child_processes: false,
            override_requested: true,
        });
        let before = book.clone();
        for operation in [
            CtlRuleType::Delete,
            CtlRuleType::Disable,
            CtlRuleType::Enable,
        ] {
            assert_eq!(
                apply(&mut book, &request(operation, &id)),
                Err(EditError::Protected)
            );
            assert_eq!(book, before);
        }
    }
}
