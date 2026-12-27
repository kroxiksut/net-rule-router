use super::*;
use nrr_platform_api::hosts_file::HostsPin;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

fn row(rule_type: &str, match_value: &str) -> RuleRowEntry {
    RuleRowEntry {
        id: "R-1".into(),
        rule_type: rule_type.into(),
        match_value: match_value.into(),
        target_route: "primary".into(),
        verify: false,
        comment: None,
        enabled: true,
        validation_status: "ok".into(),
        validation_message_key: None,
        main_route: None,
        hosts_override: None,
        origin: None,
        pinned_destinations: None,
        pinned_destinations_total: None,
    }
}

fn resp(rows: Vec<RuleRowEntry>) -> RulesListResponse {
    RulesListResponse {
        rows,
        supported_rule_types: rule_type_slugs(),
        active_revision_id: Some("rev-1".into()),
        unrecognized: 0,
        main_route_pending: 0,
        base_revision: None,
        book_source: None,
    }
}

fn hosts_map() -> HashMap<String, HostsPin> {
    let mut m = HashMap::new();
    m.insert(
        "ads.example.com".into(),
        HostsPin {
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            blocking: true,
            other: None,
        },
    );
    m.insert(
        "mirror.example.com".into(),
        HostsPin {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            blocking: false,
            other: None,
        },
    );
    m.insert(
        "v6.example.net".into(),
        HostsPin {
            ip: "2001:db8::7".parse().expect("ip"),
            blocking: false,
            other: None,
        },
    );
    m
}

/// A rule on `*.x` covers every name under it; one of them pinned in the
/// hosts file is resolved there, past the rule, and the row must say so.
#[test]
fn a_name_pinned_under_a_suffix_rule_marks_the_rule() {
    let mut r = resp(vec![
        row("domain", "*.example.com"),
        row("domain", "*.elsewhere.example"),
    ]);
    annotate_hosts_overrides(&mut r, &hosts_map());
    let ov = r.rows[0].hosts_override.as_ref().expect("annotated");
    assert_eq!(
        ov.ip, "127.0.0.1",
        "the first pinned name under it, in name order"
    );
    assert!(r.rows[1].hosts_override.is_none());
}

/// The OS answers an IPv6 lookup from the file's IPv6 lines.
#[test]
fn an_ipv6_pin_marks_its_rule() {
    let mut r = resp(vec![row("domain", "v6.example.net")]);
    annotate_hosts_overrides(&mut r, &hosts_map());
    let ov = r.rows[0].hosts_override.as_ref().expect("annotated");
    assert_eq!(ov.ip, "2001:db8::7");
}

#[test]
fn blocking_entry_annotates_domain_row() {
    let mut r = resp(vec![row("domain", "ads.example.com")]);
    annotate_hosts_overrides(&mut r, &hosts_map());
    let ov = r.rows[0].hosts_override.as_ref().expect("annotated");
    assert!(ov.blocking);
    assert_eq!(ov.ip, "127.0.0.1");
}

#[test]
fn redirect_entry_carries_real_ip() {
    let mut r = resp(vec![row("domain", "mirror.example.com")]);
    annotate_hosts_overrides(&mut r, &hosts_map());
    let ov = r.rows[0].hosts_override.as_ref().expect("annotated");
    assert!(!ov.blocking);
    assert_eq!(ov.ip, "203.0.113.7");
}

#[test]
fn matching_is_case_insensitive_and_dot_tolerant() {
    let mut r = resp(vec![row("domain", "ADS.Example.COM.")]);
    annotate_hosts_overrides(&mut r, &hosts_map());
    assert!(r.rows[0].hosts_override.is_some());
}

#[test]
fn non_matching_and_non_domain_rows_are_untouched() {
    let mut r = resp(vec![
        row("domain", "not-in-hosts.example.com"), // no hosts entry
        row("domain", "*.other.example"),          // nothing pinned under it
        row("zone", "ads.example.com"),            // zone type — skipped
        row("exact-ip", "127.0.0.1"),              // IP rule — skipped
        row("application", "browser.exe"),         // app rule — skipped
    ]);
    annotate_hosts_overrides(&mut r, &hosts_map());
    for row in &r.rows {
        assert!(
            row.hosts_override.is_none(),
            "row {} annotated",
            row.match_value
        );
    }
}

#[test]
fn empty_hosts_map_is_a_noop() {
    let mut r = resp(vec![row("domain", "ads.example.com")]);
    annotate_hosts_overrides(&mut r, &HashMap::new());
    assert!(r.rows[0].hosts_override.is_none());
}

#[test]
fn provider_annotate_uses_injected_reader() {
    use nrr_platform_api::hosts_file::StaticHostsFileReader;
    let reader = Arc::new(StaticHostsFileReader::from_pairs([(
        "ads.example.com",
        Ipv4Addr::LOCALHOST,
    )]));
    // The DB connection is never touched by `annotate`, so a throwaway
    // in-memory connection is fine for exercising the reader path.
    let conn = Arc::new(Mutex::new(
        rusqlite::Connection::open_in_memory().expect("open in-memory"),
    ));
    let provider = ProductionRulesSnapshotProvider::with_hosts_reader(conn, reader);
    let mut r = resp(vec![row("domain", "ads.example.com")]);
    provider.annotate(&mut r, "");
    assert!(
        r.rows[0]
            .hosts_override
            .as_ref()
            .expect("annotated")
            .blocking
    );
}
