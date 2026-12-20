use nrr_service_runtime::dns_compatibility::DnsCompatibilityCenter;
use nrr_service_runtime::dns_resolver_ports::ResolverPrincipalsFn;

pub(super) fn attach(center: &DnsCompatibilityCenter, served: ResolverPrincipalsFn) {
    center.attach_shared_system_dns_users(served);
}

#[cfg(test)]
mod tests {
    use super::*;
    use nrr_shared::ipc_payloads::SystemDnsIsolationStatus;
    use std::sync::Arc;

    #[test]
    fn two_served_users_report_unverified_system_dns() {
        let center = DnsCompatibilityCenter::default();
        attach(
            &center,
            Arc::new(|| vec!["unix:uid:1000".into(), "unix:uid:1001".into()]),
        );
        assert_eq!(
            center
                .snapshot(Some("unix:uid:1001"), 1)
                .system_dns_isolation,
            SystemDnsIsolationStatus::SharedUnverified
        );
        assert_eq!(
            center
                .snapshot(Some("unix:uid:1002"), 1)
                .system_dns_isolation,
            SystemDnsIsolationStatus::Unchecked
        );
    }
}
