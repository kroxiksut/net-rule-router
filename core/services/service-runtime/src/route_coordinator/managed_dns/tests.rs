use super::*;

fn entry(destination: IpAddr, table: RouteTableRef) -> RouteEntry {
    RouteEntry {
        destination,
        prefix_length: if destination.is_ipv4() { 32 } else { 128 },
        interface_index: 42,
        next_hop: if destination.is_ipv4() {
            "192.0.2.1".parse().expect("next hop")
        } else {
            "2001:db8::1".parse().expect("next hop")
        },
        metric: 7,
        is_ours: true,
        table,
    }
}

#[test]
fn managed_dns_one_missing_host_or_a_competing_route_denies_the_whole_answer() {
    let v4 = "192.0.2.11".parse().expect("v4");
    let v6 = "2001:db8::2".parse().expect("v6");
    let tables = HashSet::from([RouteTableRef::Main]);
    let addresses = [v4, v6];
    let mut rows = vec![
        (entry(v4, RouteTableRef::Main), Some(true)),
        (entry(v6, RouteTableRef::Main), Some(true)),
    ];
    let matches =
        |rows: &[(RouteEntry, Option<bool>)]| exact_hosts(rows, &tables, &addresses, 42, 42);
    assert!(matches(&rows));
    assert!(!matches(&rows[..1]));
    rows[1].0.prefix_length = 127;
    assert!(!matches(&rows));
    rows[1].0.prefix_length = 128;
    rows[1].1 = None;
    assert!(!matches(&rows));
    rows[1].1 = Some(true);
    rows[0].0.interface_index = 9;
    assert!(!matches(&rows));
    rows.push((entry(v4, RouteTableRef::Main), Some(true)));
    assert!(!matches(&rows));
}

#[test]
fn managed_dns_account_tables_must_cover_every_uid_without_falling_back_to_main() {
    let host = "192.0.2.7".parse().expect("host");
    let first = RouteTableRef::Principal(UserPrincipal::from_linux_uid(1001));
    let second = RouteTableRef::Principal(UserPrincipal::from_linux_uid(1002));
    let tables = HashSet::from([first.clone(), second.clone()]);
    let mut rows = vec![
        (entry(host, first), Some(true)),
        (entry(host, RouteTableRef::Main), Some(true)),
    ];
    assert!(!exact_hosts(&rows, &tables, &[host], 42, 42));
    rows[1].0.table = second;
    assert!(exact_hosts(&rows, &tables, &[host], 42, 42));
}

#[test]
fn managed_dns_machine_route_never_substitutes_for_an_unknown_subject() {
    let sid = "S-1-5-21-99-98-97-1001".to_owned();
    let uid = UserPrincipal::from_linux_uid(1001).as_stored().to_owned();
    assert_eq!(
        required_tables(&[sid.clone(), "S-1-5-21-99-98-97-1002".into()]),
        Some(HashSet::from([RouteTableRef::Main]))
    );
    assert!(required_tables(&[sid.clone(), uid]).is_none());
    assert!(required_tables(&[sid.clone(), sid]).is_none());
    assert!(required_tables(&["unknown".into()]).is_none());
    assert!(required_tables(&[]).is_none());
}
