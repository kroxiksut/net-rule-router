//! Conservative scope candidates for a transition hold. These are not evidence
//! that a platform installed a guard or that bootstrap traffic remains usable.

use std::collections::BTreeSet;
use std::net::IpAddr;

use nrr_domain::user_principal::UserPrincipal;
use nrr_platform_api::enforcement::{
    AppScope, DstMatch, EnforcementPlan, FlowRule, PrincipalScope,
};
use nrr_storage::managed_policy_transition::ManagedTransitionManifest;

const MAX_CHANGED_FLOWS: usize = 65_536;
const MAX_DESTINATIONS: usize = 4_096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardDestination {
    pub principal: UserPrincipal,
    pub destination: IpAddr,
}

/// Reconstruct the bounded hold scope from the exact plans pinned in a journal.
/// A successful result describes intent only; it does not attest installed filters.
pub fn compile_manifest(
    manifest: &ManagedTransitionManifest,
) -> Result<Vec<GuardDestination>, String> {
    let plans = crate::managed_policy_manifest::decode(manifest)?;
    let mut total_flows = 0usize;
    for pair in &plans {
        total_flows = total_flows
            .checked_add(pair.previous.flows.len())
            .and_then(|n| n.checked_add(pair.proposed.flows.len()))
            .ok_or("managed guard flow count overflow")?;
        if total_flows > MAX_CHANGED_FLOWS {
            return Err("managed guard flow count exceeds its bound".into());
        }
    }
    let mut scope = Vec::new();
    for pair in plans {
        let destinations = compile(&pair.previous, &pair.proposed)?;
        if scope.len().saturating_add(destinations.len()) > MAX_DESTINATIONS {
            return Err("managed guard destination count exceeds its bound".into());
        }
        scope.extend(destinations);
    }
    Ok(scope)
}

/// Derive a conservative set of user/destination pairs from changed flows.
/// Each pair covers every application, port and protocol for that user and
/// address. Route changes and broader flow changes need another mechanism.
/// A caller must separately attest route ownership, bootstrap exceptions,
/// existing filter precedence and live enforcement.
pub fn compile(
    previous: &EnforcementPlan,
    proposed: &EnforcementPlan,
) -> Result<Vec<GuardDestination>, String> {
    if previous.principal != proposed.principal || !previous.principal.has_valid_os_user_key() {
        return Err("managed guard principal is invalid or changed".into());
    }
    if previous.routes != proposed.routes || previous.policy_rules != proposed.policy_rules {
        return Err("managed guard cannot cover a route or policy-routing change".into());
    }
    if previous.flows.len().saturating_add(proposed.flows.len()) > MAX_CHANGED_FLOWS {
        return Err("managed guard flow count exceeds its bound".into());
    }
    let mut destinations = BTreeSet::new();
    // Order can break ties between otherwise equal rules. Inspect both sides
    // of every changed position, including insertions and removals.
    for index in 0..previous.flows.len().max(proposed.flows.len()) {
        let before = previous.flows.get(index);
        let after = proposed.flows.get(index);
        if before == after {
            continue;
        }
        for flow in before.into_iter().chain(after) {
            let destination = scoped_destination(flow, &previous.principal)?;
            destinations.insert(destination);
            if destinations.len() > MAX_DESTINATIONS {
                return Err("managed guard destination count exceeds its bound".into());
            }
        }
    }
    Ok(destinations
        .into_iter()
        .map(|destination| GuardDestination {
            principal: previous.principal.clone(),
            destination,
        })
        .collect())
}

fn scoped_destination(flow: &FlowRule, principal: &UserPrincipal) -> Result<IpAddr, String> {
    if !matches!(&flow.principal, PrincipalScope::User(user) if user == principal)
        || !matches!(flow.app, AppScope::Any)
    {
        return Err(
            "managed guard cannot cover a machine, foreign or application-scoped change".into(),
        );
    }
    let address = match flow.flow.dst {
        DstMatch::HostV4(address)
        | DstMatch::SubnetV4 {
            net: address,
            prefix: 32,
        } => IpAddr::V4(address),
        DstMatch::HostV6(address)
        | DstMatch::SubnetV6 {
            net: address,
            prefix: 128,
        } => IpAddr::V6(address),
        _ => return Err("managed guard requires an exact destination host".into()),
    };
    let invalid = match address {
        IpAddr::V4(ip) => {
            ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_broadcast()
                || ip.is_link_local()
        }
        IpAddr::V6(ip) => {
            ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
                || ip.to_ipv4_mapped().is_some()
        }
    };
    if invalid {
        return Err("managed guard cannot bind a special or scoped destination".into());
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_platform_api::enforcement::{
        AppScope, Coverage, DstMatch, EgressConstraint, FlowMatch, FlowRule, Precedence,
        PrecedenceClass, PrincipalScope, Verdict,
    };

    fn native_principal(id: u32) -> UserPrincipal {
        use nrr_domain::rules_file::HostPlatform;
        match HostPlatform::compiled() {
            HostPlatform::Windows => {
                UserPrincipal::from_windows_sid(&format!("S-1-5-21-1-2-3-{id}")).expect("SID")
            }
            HostPlatform::Linux => UserPrincipal::from_linux_uid(id),
            HostPlatform::MacOS => UserPrincipal::from_macos_uid(id),
        }
    }

    fn plan() -> EnforcementPlan {
        EnforcementPlan {
            principal: native_principal(1001),
            flows: vec![],
            routes: vec![],
            policy_rules: vec![],
        }
    }

    fn rule(principal: &UserPrincipal, address: [u8; 4]) -> FlowRule {
        FlowRule {
            verdict: Verdict::Block,
            precedence: Precedence {
                class: PrecedenceClass::KillSwitchBlock,
                ordinal: 1,
            },
            flow: FlowMatch {
                dst: DstMatch::HostV4(address.into()),
                dst_port: None,
                protocol: None,
            },
            principal: PrincipalScope::User(principal.clone()),
            app: AppScope::Any,
            egress: EgressConstraint::Any,
            coverage: Coverage::AllPackets,
            observed_by_program: false,
        }
    }

    fn manifest(plans: &[(EnforcementPlan, EnforcementPlan)]) -> ManagedTransitionManifest {
        use nrr_platform_api::enforcement::managed_plan;
        use nrr_storage::managed_policy_transition::ManagedTransitionSubject;
        ManagedTransitionManifest::new(
            "neutral-enforcement-v1".into(),
            plans
                .iter()
                .map(|(before, after)| ManagedTransitionSubject {
                    principal: before.principal.clone(),
                    previous_plan: managed_plan::encode(before).expect("previous"),
                    proposed_plan: managed_plan::encode(after).expect("proposed"),
                })
                .collect(),
        )
        .expect("manifest")
    }

    #[test]
    fn journal_scope_preserves_distinct_users_of_the_same_address() {
        let mut pairs = Vec::new();
        for uid in [1002, 1001] {
            let mut before = plan();
            before.principal = native_principal(uid);
            let mut after = plan();
            after.principal = before.principal.clone();
            after.flows.push(rule(&after.principal, [192, 0, 2, 1]));
            pairs.push((before, after));
        }
        let scope = compile_manifest(&manifest(&pairs)).expect("journal scope");
        assert_eq!(scope.len(), 2);
        assert_ne!(scope[0].principal, scope[1].principal);
        assert_eq!(scope[0].destination, scope[1].destination);
    }

    #[test]
    fn journal_scope_refuses_an_unsupported_subject_even_after_a_valid_one() {
        use nrr_platform_api::enforcement::{EgressRef, RouteIntent, RouteTableRef};
        let valid_before = plan();
        let mut valid_after = plan();
        valid_after
            .flows
            .push(rule(&valid_after.principal, [192, 0, 2, 1]));
        let mut before = plan();
        let mut after = plan();
        before.principal = native_principal(1002);
        after.principal = before.principal.clone();
        after.routes.push(RouteIntent {
            dst: DstMatch::Any,
            egress: EgressRef::Secondary,
            metric: 1,
            table: RouteTableRef::Main,
        });
        assert!(
            compile_manifest(&manifest(&[(valid_before, valid_after), (before, after)])).is_err()
        );
    }

    #[test]
    fn journal_scope_rejects_an_unknown_manifest_format() {
        let valid = manifest(&[(plan(), plan())]);
        let unknown = ManagedTransitionManifest::new("other-v1".into(), valid.subjects().to_vec())
            .expect("opaque manifest");
        assert!(compile_manifest(&unknown).is_err());
    }

    #[test]
    fn a_changed_host_rule_requires_both_old_and_new_destinations() {
        let mut previous = plan();
        previous
            .flows
            .push(rule(&previous.principal, [192, 0, 2, 1]));
        let mut proposed = plan();
        proposed
            .flows
            .push(rule(&proposed.principal, [192, 0, 2, 2]));
        let scopes = compile(&previous, &proposed).expect("bounded user scope");
        assert_eq!(scopes.len(), 2);
        assert_eq!(
            scopes[0].destination,
            "192.0.2.1".parse::<IpAddr>().expect("IP")
        );
        assert_eq!(
            scopes[1].destination,
            "192.0.2.2".parse::<IpAddr>().expect("IP")
        );
        assert!(scopes
            .iter()
            .all(|scope| scope.principal == previous.principal));
    }

    #[test]
    fn a_machine_wide_or_unbounded_change_cannot_be_held_as_one_user_host() {
        let previous = plan();
        let mut proposed = plan();
        let mut changed = rule(&proposed.principal, [192, 0, 2, 1]);
        changed.principal = PrincipalScope::Machine;
        proposed.flows.push(changed.clone());
        assert!(compile(&previous, &proposed).is_err());
        changed.principal = PrincipalScope::User(proposed.principal.clone());
        changed.flow.dst = DstMatch::Any;
        proposed.flows[0] = changed;
        assert!(compile(&previous, &proposed).is_err());
    }

    #[test]
    fn a_route_change_cannot_be_claimed_covered_by_destination_filters() {
        use nrr_platform_api::enforcement::{EgressRef, RouteIntent, RouteTableRef};
        let previous = plan();
        let mut proposed = plan();
        proposed.routes.push(RouteIntent {
            dst: DstMatch::Any,
            egress: EgressRef::Secondary,
            metric: 1,
            table: RouteTableRef::Main,
        });
        assert!(compile(&previous, &proposed).is_err());
    }

    #[test]
    fn special_addresses_and_other_users_cannot_be_held_as_ordinary_hosts() {
        let previous = plan();
        for destination in [
            DstMatch::HostV4(std::net::Ipv4Addr::LOCALHOST),
            DstMatch::HostV4(std::net::Ipv4Addr::UNSPECIFIED),
            DstMatch::HostV6("fe80::1".parse().expect("IPv6")),
            DstMatch::HostV6("::ffff:192.0.2.1".parse().expect("IPv6")),
        ] {
            let mut proposed = plan();
            let mut changed = rule(&proposed.principal, [192, 0, 2, 1]);
            changed.flow.dst = destination;
            proposed.flows.push(changed);
            assert!(compile(&previous, &proposed).is_err());
        }
        let mut proposed = plan();
        proposed
            .flows
            .push(rule(&UserPrincipal::from_linux_uid(1002), [192, 0, 2, 1]));
        assert!(compile(&previous, &proposed).is_err());
    }

    #[test]
    fn repeated_host_changes_are_deduplicated_and_ipv6_is_preserved() {
        let previous = plan();
        let mut proposed = plan();
        let mut changed = rule(&proposed.principal, [192, 0, 2, 1]);
        changed.flow.dst = DstMatch::HostV6("2001:db8::1".parse().expect("IPv6"));
        proposed.flows.extend([changed.clone(), changed]);
        let scopes = compile(&previous, &proposed).expect("bounded IPv6 scope");
        assert_eq!(scopes.len(), 1);
        assert_eq!(
            scopes[0].destination,
            "2001:db8::1".parse::<IpAddr>().expect("IP")
        );
    }
}
