use super::*;

#[test]
fn apex_and_www_suffix_offers_are_one_decision_and_one_rule() {
    for names in [
        ["notion.so", "www.notion.so"],
        ["www.notion.so", "notion.so"],
    ] {
        let f = fixture(AutoRulesMode::Suggest);
        for host in names {
            assert!(f
                .engine
                .note_placeholder_answer_host(SID, host, wall_clock()));
        }
        let offers = f.engine.candidates(SID);
        assert_eq!(
            offers.len(),
            1,
            "the same suffix rule must not be offered twice"
        );
        let result = f
            .engine
            .accept(SID, &[offers[0].id.clone()], false, wall_clock())
            .expect("accept");
        assert_eq!(result.unknown, 0);
        let calls = f.author.calls();
        assert_eq!(calls[0].1.len(), 1);
        assert_eq!(calls[0].1[0].value, "notion.so");
        assert!(f.engine.candidates(SID).is_empty());
    }
}

#[test]
fn apex_and_www_http_path_offers_keep_the_www_anchor_when_accepted() {
    for names in [
        ["notion.so", "www.notion.so"],
        ["www.notion.so", "notion.so"],
    ] {
        let f = fixture(AutoRulesMode::Suggest);
        for host in names {
            assert!(f
                .engine
                .note_http_path_reachability(SID, host, wall_clock()));
        }
        let offers = f.engine.candidates(SID);
        assert_eq!(offers.len(), 1, "one site pair must produce one offer");
        assert_eq!(offers[0].match_kind, AUTO_RULE_MATCH_KIND_SUFFIX);
        assert_eq!(offers[0].proposed_match, "notion.so");
        assert!(offers[0]
            .observed_members
            .iter()
            .any(|host| host == "www.notion.so"));

        f.engine
            .accept(SID, &[offers[0].id.clone()], false, wall_clock())
            .expect("accept suggestion");
        let calls = f.author.calls();
        assert_eq!(calls[0].1.len(), 1);
        assert_eq!(calls[0].1[0].value, "notion.so");
        assert_eq!(calls[0].1[0].match_kind, AuthoredMatchKind::SuffixDomain);
        assert_eq!(calls[0].1[0].anchor, "www.notion.so");
    }
}

#[test]
fn dismissing_the_group_remembers_both_names() {
    let f = fixture(AutoRulesMode::Suggest);
    for host in ["notion.so", "www.notion.so"] {
        assert!(f
            .engine
            .note_placeholder_answer_host(SID, host, wall_clock()));
    }
    let offers = f.engine.candidates(SID);
    assert_eq!(offers.len(), 1);
    f.engine.dismiss(SID, &[offers[0].id.clone()], wall_clock());
    assert!(f.engine.candidates(SID).is_empty());
    for host in ["notion.so", "www.notion.so"] {
        assert!(!f
            .engine
            .note_placeholder_answer_host(SID, host, wall_clock()));
    }
}

#[test]
fn www_offers_with_conflicting_routes_remain_separate() {
    let f = fixture(AutoRulesMode::Suggest);
    let mut apex = main_link_dto(
        "notion.so",
        "notion.so",
        AUTO_RULE_SIGNAL_PLACEHOLDER_ANSWER,
        AUTO_RULE_PRIMARY_BEHAVIOR_STALLS,
    );
    apex.id = "apex".into();
    let mut www = main_link_dto(
        "www.notion.so",
        "www.notion.so",
        AUTO_RULE_SIGNAL_PLACEHOLDER_ANSWER,
        AUTO_RULE_PRIMARY_BEHAVIOR_STALLS,
    );
    www.id = "www".into();
    www.match_kind = AUTO_RULE_MATCH_KIND_SUFFIX.into();
    www.route = RouteRole::Primary.slug().into();
    let candidates = [apex, www]
        .into_iter()
        .filter_map(PendingCandidate::from_dto)
        .collect();
    f.engine.park(SID, candidates, unix_ms(wall_clock()));
    assert_eq!(f.engine.candidates(SID).len(), 2);
}

#[test]
fn a_www_failure_offers_and_accepts_the_site_without_losing_the_observed_host() {
    let f = fixture(AutoRulesMode::Suggest);
    f.rules.also_route(&["www.manual.example"]);
    let manual_suffix = CanonicalRule {
        address_match: Some(CanonicalAddressMatch::SuffixDomain(
            "www.manual-suffix.example".into(),
        )),
        ..exact_rule("www.manual-suffix.example")
    };
    {
        let mut book = f.rules.book.lock().expect("rules");
        let mut rules = book.secondary.rules().to_vec();
        rules.push(manual_suffix.clone());
        book.secondary = CanonicalRuleSet::from_rules(rules);
    }
    assert!(f
        .engine
        .note_placeholder_answer_host(SID, "WWW.Patreon.COM.", wall_clock()));
    let candidates = f.engine.candidates(SID);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].proposed_match, "www.patreon.com");
    assert_eq!(candidates[0].anchor, "www.patreon.com");
    assert_eq!(
        candidates[0].id,
        candidate_id(SID, AUTO_RULE_MATCH_KIND_SUFFIX, "www.patreon.com")
    );
    f.engine
        .accept(SID, &[candidates[0].id.clone()], false, wall_clock())
        .expect("accept suggestion");
    let calls = f.author.calls();
    assert_eq!(calls[0].1[0].value, "patreon.com");
    assert_eq!(calls[0].1[0].anchor, "www.patreon.com");
    assert_eq!(calls[0].1[0].match_kind, AuthoredMatchKind::SuffixDomain);
    let book = f.rules.active_rules().expect("rules").rule_book;
    assert!(book.secondary.rules().iter().any(|rule| {
        rule.address_match == Some(CanonicalAddressMatch::SuffixDomain("patreon.com".into()))
    }));
    assert!(book.secondary.rules().iter().any(|rule| {
        rule.address_match
            == Some(CanonicalAddressMatch::ExactFqdn(
                "www.manual.example".into(),
            ))
    }));
    assert!(book.secondary.rules().contains(&manual_suffix));
}

#[test]
fn a_www_companion_is_written_automatically_for_the_site() {
    let f = fixture(AutoRulesMode::Auto);
    let proposal = CompanionProposal {
        anchor_hostname: "site.example".into(),
        proposed: nrr_domain::companion_affinity::ProposedCompanionMatch::ExactHost(
            "www.patreon.com".into(),
        ),
        route: RouteRole::Secondary,
        signal: CompanionSignal::CoActivity,
        affinity: 1.0,
        nearest_share: 1.0,
        distinct_windows: 3,
        first_seen_ms: 1,
        last_seen_ms: 2,
        primary_behavior: PrimaryBehavior::Unknown,
        observed_members: Vec::new(),
        less_certain: None,
    };
    let candidate = to_candidate(
        &proposal,
        candidate_id(SID, AUTO_RULE_MATCH_KIND_SUFFIX, "www.patreon.com"),
    );
    assert_eq!(candidate.dto.proposed_match, "www.patreon.com");
    assert_eq!(f.engine.author_now(SID, &[candidate], wall_clock()), 1);
    let calls = f.author.calls();
    assert_eq!(calls[0].1[0].value, "patreon.com");
    assert_eq!(calls[0].1[0].anchor, "site.example");
    let book = f.rules.active_rules().expect("rules").rule_book;
    assert!(book.secondary.rules().iter().any(|rule| {
        rule.address_match == Some(CanonicalAddressMatch::SuffixDomain("patreon.com".into()))
    }));
}

#[test]
fn an_older_www_suggestion_normalizes_only_its_automatic_suffix() {
    let mut dto = main_link_dto(
        "www.patreon.com",
        "www.patreon.com",
        AUTO_RULE_SIGNAL_PLACEHOLDER_ANSWER,
        AUTO_RULE_PRIMARY_BEHAVIOR_STALLS,
    );
    dto.match_kind = AUTO_RULE_MATCH_KIND_SUFFIX.into();
    let suffix = PendingCandidate::from_dto(dto.clone()).expect("stored suffix");
    assert_eq!(suffix.authored_rule().value, "patreon.com");
    assert_eq!(suffix.authored_rule().anchor, "www.patreon.com");
    dto.match_kind = AUTO_RULE_MATCH_KIND_EXACT.into();
    let exact = PendingCandidate::from_dto(dto).expect("stored exact host");
    assert_eq!(exact.authored_rule().value, "www.patreon.com");
    for host in [
        "www.com",
        "www.co.uk",
        "www.github.io",
        "cdn.www.patreon.com",
    ] {
        let dto = main_link_dto(
            host,
            host,
            AUTO_RULE_SIGNAL_PLACEHOLDER_ANSWER,
            AUTO_RULE_PRIMARY_BEHAVIOR_STALLS,
        );
        let candidate = PendingCandidate::from_dto(dto).expect("stored suffix");
        assert_eq!(candidate.authored_rule().value, host);
    }
}
