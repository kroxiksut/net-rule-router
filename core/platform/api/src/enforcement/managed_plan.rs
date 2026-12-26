//! Versioned, bounded persistence of neutral plans for managed transitions.
//! A decoded plan is intent only. The platform must revalidate live bindings
//! and independently verify its actual enforcement before releasing a guard.
//! The serialized enum variants and field order are part of version 1. Changes
//! to their wire representation require a new version and an explicit recovery
//! policy for older records.

use super::{
    AppScope, DstMatch, EgressConstraint, EgressRef, EnforcementPlan, PrincipalScope,
    RouteSelector, RouteTableRef, UserPrincipal,
};
use std::io::{self, Write};

/// Matches the per-plan limit of the durable transition manifest.
pub const MAX_PLAN_BYTES: usize = 256 * 1024;
const MAX_RULES: usize = 4096;
const MAX_ROUTES: usize = 2048;
const MAX_TEXT: usize = 4096;
const HEADER: &[u8] = if cfg!(windows) {
    b"NRRP1W\n"
} else if cfg!(target_os = "linux") {
    b"NRRP1L\n"
} else if cfg!(target_os = "macos") {
    b"NRRP1M\n"
} else {
    b"NRRP1?\n"
};

/// Encode a plan for this OS. The format preserves rule order and refuses
/// unsupported or oversized input rather than truncating protection.
pub fn encode(plan: &EnforcementPlan) -> Result<Vec<u8>, String> {
    validate(plan)?;
    let mut output = BoundedWriter(HEADER.to_vec());
    serde_json::to_writer(&mut output, plan).map_err(|e| e.to_string())?;
    Ok(output.0)
}

/// Accept only the canonical encoding for this OS and version. Decoding
/// never authorizes application of the plan to the running system.
pub fn decode(bytes: &[u8]) -> Result<EnforcementPlan, String> {
    if bytes.len() > MAX_PLAN_BYTES || !bytes.starts_with(HEADER) {
        return Err("unsupported or oversized managed plan".into());
    }
    let plan: EnforcementPlan =
        serde_json::from_slice(&bytes[HEADER.len()..]).map_err(|e| e.to_string())?;
    if encode(&plan)? != bytes {
        return Err("noncanonical managed plan".into());
    }
    Ok(plan)
}

struct BoundedWriter(Vec<u8>);

impl Write for BoundedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_PLAN_BYTES.saturating_sub(self.0.len()) {
            return Err(io::Error::other("managed plan exceeds size limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn validate(plan: &EnforcementPlan) -> Result<(), String> {
    if validate_principal(&plan.principal).is_err()
        || plan.flows.len() > MAX_RULES
        || plan.routes.len() > MAX_ROUTES
        || plan.policy_rules.len() > MAX_ROUTES
    {
        return Err("invalid principal or excessive managed plan size".into());
    }
    for flow in &plan.flows {
        validate_dst(flow.flow.dst)?;
        if let PrincipalScope::User(user) = &flow.principal {
            validate_principal(user)?;
        }
        if let AppScope::Program { key, exe_paths } = &flow.app {
            if key.is_empty() || key.len() > MAX_TEXT || exe_paths.len() > 16 {
                return Err("invalid managed plan application".into());
            }
            if exe_paths.iter().any(|path| {
                path.to_str()
                    .is_none_or(|value| value.is_empty() || value.len() > MAX_TEXT)
            }) {
                return Err("invalid managed plan application path".into());
            }
        }
        if let EgressConstraint::OnlyVia(egress) = &flow.egress {
            validate_egress(egress)?;
        }
    }
    for route in &plan.routes {
        validate_dst(route.dst)?;
        validate_egress(&route.egress)?;
        validate_table(&route.table)?;
    }
    for rule in &plan.policy_rules {
        if let RouteSelector::Uid(user) = &rule.selector {
            validate_principal(user)?;
        }
        validate_table(&rule.table)?;
    }
    Ok(())
}

fn validate_principal(user: &UserPrincipal) -> Result<(), String> {
    let key = user.as_stored();
    let same_os = if cfg!(windows) {
        key.starts_with("S-1-")
    } else if cfg!(target_os = "linux") {
        key.starts_with("unix:uid:")
    } else if cfg!(target_os = "macos") {
        key.starts_with("mac:uid:")
    } else {
        false
    };
    if same_os && user.has_valid_os_user_key() {
        Ok(())
    } else {
        Err("invalid managed plan principal".into())
    }
}

fn validate_dst(dst: DstMatch) -> Result<(), String> {
    match dst {
        DstMatch::SubnetV4 { prefix, .. } if prefix > 32 => Err("invalid IPv4 prefix".into()),
        DstMatch::SubnetV6 { prefix, .. } if prefix > 128 => Err("invalid IPv6 prefix".into()),
        _ => Ok(()),
    }
}

fn validate_egress(egress: &EgressRef) -> Result<(), String> {
    match egress {
        EgressRef::Adapter(id) if id.0.is_empty() || id.0.len() > MAX_TEXT => {
            Err("invalid managed plan adapter".into())
        }
        _ => Ok(()),
    }
}

fn validate_table(table: &RouteTableRef) -> Result<(), String> {
    match table {
        RouteTableRef::Principal(user) => validate_principal(user),
        _ => Ok(()),
    }
}

pub(super) mod principal_wire {
    use super::UserPrincipal;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &UserPrincipal,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(value.as_stored())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<UserPrincipal, D::Error> {
        let value = String::deserialize(deserializer)?;
        let principal = UserPrincipal::from_stored(&value)
            .map_err(|_| serde::de::Error::custom("invalid principal"))?;
        if !principal.has_valid_os_user_key() {
            return Err(serde::de::Error::custom("invalid OS user principal"));
        }
        Ok(principal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforcement::{
        AppScope, Coverage, DstMatch, EgressConstraint, FlowMatch, FlowRule, Precedence,
        PrecedenceClass, PrincipalScope, Verdict,
    };

    fn plan() -> EnforcementPlan {
        let principal = if cfg!(windows) {
            UserPrincipal::from_windows_sid("S-1-5-21-1-2-3-1001").expect("test SID")
        } else if cfg!(target_os = "macos") {
            UserPrincipal::from_macos_uid(1001)
        } else {
            UserPrincipal::from_linux_uid(1001)
        };
        EnforcementPlan {
            principal: principal.clone(),
            flows: vec![FlowRule {
                verdict: Verdict::Block,
                precedence: Precedence {
                    class: PrecedenceClass::HardBlock,
                    ordinal: 1,
                },
                flow: FlowMatch {
                    dst: DstMatch::Any,
                    dst_port: None,
                    protocol: None,
                },
                principal: PrincipalScope::User(principal),
                app: AppScope::Any,
                egress: EgressConstraint::Any,
                coverage: Coverage::AllPackets,
                observed_by_program: false,
            }],
            routes: vec![],
            policy_rules: vec![],
        }
    }

    #[test]
    fn replay_preserves_order_and_all_conditions() {
        let original = plan();
        let bytes = encode(&original).expect("encode a valid plan");
        assert_eq!(decode(&bytes).expect("decode"), original);
        assert_eq!(encode(&original).expect("encode again"), bytes);
    }

    #[test]
    fn rejects_truncated_oversized_and_noncanonical_records() {
        let bytes = encode(&plan()).expect("encode");
        assert!(decode(&bytes[..bytes.len() - 1]).is_err());
        let mut extra = bytes.clone();
        extra.push(b' ');
        assert!(decode(&extra).is_err());
        assert!(decode(&vec![0; 256 * 1024 + 1]).is_err());
    }

    #[test]
    fn refuses_baseline_as_a_real_os_principal() {
        let mut invalid = plan();
        invalid.principal = UserPrincipal::baseline();
        assert!(encode(&invalid).is_err());
    }

    #[test]
    fn replay_preserves_routes_selectors_and_egress() {
        use crate::enforcement::{AdapterId, PolicyRoutingRule, RouteIntent};
        use std::net::Ipv4Addr;

        let mut original = plan();
        let principal = original.principal.clone();
        original.routes.push(RouteIntent {
            dst: DstMatch::SubnetV4 {
                net: Ipv4Addr::new(192, 0, 2, 0),
                prefix: 24,
            },
            egress: EgressRef::Adapter(AdapterId("test-adapter".into())),
            metric: 17,
            table: RouteTableRef::Principal(principal.clone()),
        });
        original.policy_rules.push(PolicyRoutingRule {
            selector: RouteSelector::Uid(principal),
            table: original.routes[0].table.clone(),
            priority: 1234,
        });
        original.flows[0].egress = EgressConstraint::OnlyVia(EgressRef::Secondary);
        assert_eq!(
            decode(&encode(&original).expect("encode")).expect("decode"),
            original
        );
    }

    #[test]
    fn refuses_invalid_network_prefix_and_excess_rules() {
        let mut invalid = plan();
        invalid.flows[0].flow.dst = DstMatch::SubnetV4 {
            net: std::net::Ipv4Addr::LOCALHOST,
            prefix: 33,
        };
        assert!(encode(&invalid).is_err());
        let mut excessive = plan();
        excessive.flows = vec![excessive.flows[0].clone(); MAX_RULES + 1];
        assert!(encode(&excessive).is_err());
    }
}
