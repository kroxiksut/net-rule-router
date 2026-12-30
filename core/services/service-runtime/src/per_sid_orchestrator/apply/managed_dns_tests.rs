use super::*;
use crate::killswitch_codegen::{kill_switch_filters, KillSwitchProtocols};

const SID: &str = "S-1-5-21-99-98-97-1001";

fn projected(spec: &WfpFilterSpec) -> WfpFilterRecord {
    WfpFilterRecord {
        id: spec.id,
        layer: spec.layer,
        action: spec.action,
        address_projection_complete: true,
        remote_ip: spec.remote_ip,
        remote_ip_set: spec.remote_ip_set.clone(),
        remote_ip_set_v6: spec.remote_ip_set_v6.clone(),
        remote_port: spec.remote_port,
        weight: spec.weight,
        user_sid: spec.user_sid.clone(),
        app_pattern: spec.app_pattern.clone(),
        local_interface_luid: spec.local_interface_luid,
        remote_subnet: spec.remote_subnet,
        remote_subnet_v6: spec.remote_subnet_v6,
        remote_subnet_set: spec.remote_subnet_set.clone(),
        ip_protocol: spec.ip_protocol,
    }
}

#[test]
fn managed_dns_single_v6_host_must_survive_native_readback_as_an_exact_prefix() {
    let host = "2001:db8::7".parse::<std::net::Ipv6Addr>().expect("host");
    let pair = kill_switch_filters(SID, &[host.into()], 42, KillSwitchProtocols::from_bits(3));
    assert_eq!(pair.len(), 2);
    for spec in pair {
        let mut row = projected(&spec);
        assert_eq!(row.remote_ip_set_v6, [host]);
        row.remote_ip_set_v6.clear();
        row.remote_subnet_v6 = Some((host, 128));
        assert!(
            readback_matches_spec(&row, &spec),
            "one host is decoded as /128"
        );
        row.remote_subnet_v6 = Some((host, 127));
        assert!(!readback_matches_spec(&row, &spec));
        row.remote_subnet_v6 = Some((host, 128));
        row.remote_ip_set_v6.push(host);
        assert!(!readback_matches_spec(&row, &spec), "ambiguous conditions");
    }
}

#[test]
fn managed_dns_one_missing_or_scoped_block_cannot_protect_an_address() {
    let address = "192.0.2.7".parse().expect("address");
    let filters = kill_switch_filters(SID, &[address], 42, KillSwitchProtocols::from_bits(3));
    let rows = filters.iter().map(projected).collect::<Vec<_>>();
    let proof = |rows: &[WfpFilterRecord]| managed_dns::paired_hosts(SID, rows);
    let luid = std::num::NonZeroU64::new(42).expect("interface");
    assert_eq!(proof(&rows), HashSet::from([(address, luid)]));
    assert!(proof(&rows[..1]).is_empty());
    assert!(proof(&rows[1..]).is_empty());
    for edit in [
        |r: &mut WfpFilterRecord| r.remote_port = Some(443),
        |r: &mut WfpFilterRecord| r.ip_protocol = Some(6),
        |r: &mut WfpFilterRecord| r.address_projection_complete = false,
        |r: &mut WfpFilterRecord| r.user_sid = Some("S-1-5-21-99-98-97-1002".into()),
        |r: &mut WfpFilterRecord| r.local_interface_luid = Some(42),
        |r: &mut WfpFilterRecord| r.weight += 1,
        |r: &mut WfpFilterRecord| r.remote_ip_set.push(std::net::Ipv4Addr::LOCALHOST),
    ] {
        let mut edited = rows.clone();
        edit(&mut edited[1]);
        assert!(proof(&edited).is_empty());
    }
    let mut invalid = rows.clone();
    invalid[0].local_interface_luid = Some(0);
    assert!(proof(&invalid).is_empty());
    let mut duplicate = rows.clone();
    duplicate.push(rows[1].clone());
    assert!(proof(&duplicate).is_empty());
}

#[test]
fn managed_dns_v6_readback_keeps_only_the_exact_host_on_the_requested_link() {
    let v6 = "2001:db8::7".parse::<std::net::Ipv6Addr>().expect("host");
    let pair = kill_switch_filters(SID, &[v6.into()], 42, KillSwitchProtocols::from_bits(3));
    let mut rows = pair.iter().map(projected).collect::<Vec<_>>();
    for row in &mut rows {
        row.remote_ip_set_v6.clear();
        row.remote_subnet_v6 = Some((v6, 128));
    }
    let luid = std::num::NonZeroU64::new(42).expect("interface");
    assert_eq!(
        managed_dns::paired_hosts(SID, &rows),
        HashSet::from([(v6.into(), luid)])
    );
    for row in &mut rows {
        row.remote_subnet_v6 = Some((v6, 127));
    }
    assert!(managed_dns::paired_hosts(SID, &rows).is_empty());
}
