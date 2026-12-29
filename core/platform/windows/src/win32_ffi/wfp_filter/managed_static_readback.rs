//! Strict readback of an explicitly supplied set of static IPv4/IPv6 ALE filters.

include!("managed_static_impl.rs");

#[cfg(test)]
mod tests {
    use super::*;

    fn static_spec() -> WfpFilterSpec {
        WfpFilterSpec {
            layer: WfpLayerKey::AleAuthConnectV4,
            action: WfpAction::Block,
            remote_ip: Some(Ipv4Addr::new(192, 0, 2, 1)),
            remote_ip_set: Vec::new(),
            remote_ip_set_v6: Vec::new(),
            remote_port: None,
            weight: 42,
            id: WfpFilterId::from_raw(1),
            user_sid: Some("S-1-5-21-1-2-3-1001".into()),
            app_pattern: None,
            local_interface_luid: None,
            remote_subnet: None,
            remote_subnet_v6: None,
            remote_subnet_set: Vec::new(),
            ip_protocol: None,
        }
    }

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
    fn managed_full_set_rejects_missing_extra_duplicate_and_unprojectable_rows() {
        let spec = static_spec();
        let row = projected(&spec);
        assert!(complete_set_matches(
            std::slice::from_ref(&spec),
            std::slice::from_ref(&row)
        ));
        assert!(!complete_set_matches(std::slice::from_ref(&spec), &[]));
        assert!(!complete_set_matches(
            std::slice::from_ref(&spec),
            &[row.clone(), row.clone()]
        ));
        let mut extra = row.clone();
        extra.id = WfpFilterId::from_raw(999);
        assert!(!complete_set_matches(
            std::slice::from_ref(&spec),
            &[row.clone(), extra]
        ));
        let mut unknown = row.clone();
        unknown.address_projection_complete = false;
        assert!(!complete_set_matches(
            std::slice::from_ref(&spec),
            &[unknown]
        ));
        let mut changed = row;
        changed.weight += 1;
        assert!(!complete_set_matches(&[spec], &[changed]));
    }

    #[test]
    fn managed_namespace_rejects_foreign_keys_in_our_sublayer() {
        let mut row = FWPM_FILTER0 {
            filterKey: GUID::from_u128(0),
            subLayerKey: NRR_SUBLAYER_GUID,
            ..FWPM_FILTER0::default()
        };
        assert!(!super::super::managed_namespace_allowed(&row));
        row.subLayerKey = GUID::from_u128(0);
        assert!(super::super::managed_namespace_allowed(&row));
        row.filterKey = filter_id_to_guid(WfpFilterId::from_raw(1));
        assert!(!super::super::managed_namespace_allowed(&row));
        row.subLayerKey = NRR_SUBLAYER_GUID;
        assert!(super::super::managed_namespace_allowed(&row));
    }

    #[test]
    fn managed_static_scope_rejects_unrepresentable_conditions() {
        let spec = static_spec();
        assert!(supported(&spec));
        assert!(!supported(&WfpFilterSpec {
            remote_port: Some(443),
            ..spec.clone()
        }));
        assert!(!supported(&WfpFilterSpec {
            app_pattern: Some("C:\\example.exe".into()),
            ..spec.clone()
        }));
        assert!(!supported(&WfpFilterSpec {
            remote_ip: None,
            ..spec.clone()
        }));
        assert!(!supported(&WfpFilterSpec {
            local_interface_luid: Some(0),
            ..spec
        }));
    }

    #[test]
    fn managed_static_scope_rejects_duplicate_keys_and_empty_requests() {
        let spec = static_spec();
        assert!(!supported_set(&[]));
        assert!(!supported_set(&[spec.clone(), spec]));
    }

    #[test]
    fn managed_static_packed_filters_require_every_distinct_address() {
        let first = Ipv4Addr::new(192, 0, 2, 1);
        let second = Ipv4Addr::new(192, 0, 2, 2);
        let spec = WfpFilterSpec {
            remote_ip: None,
            remote_ip_set: vec![first, second],
            ..static_spec()
        };
        assert!(supported(&spec));
        let mut user_bytes = [1u8, 2, 3];
        let mut user = FWP_BYTE_BLOB {
            size: user_bytes.len() as u32,
            data: user_bytes.as_mut_ptr(),
        };
        let mut conditions = [
            condition_remote_ip_v4(second),
            condition_user_id(&mut user),
            condition_remote_ip_v4(first),
        ];
        let mut weight = spec.weight;
        let value = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight,
            },
        };
        let row = FWPM_FILTER0 {
            filterKey: filter_id_to_guid(spec.id),
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: NRR_SUBLAYER_GUID,
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..FWPM_ACTION0::default()
            },
            flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
            weight: value,
            effectiveWeight: value,
            numFilterConditions: 3,
            filterCondition: conditions.as_mut_ptr(),
            ..FWPM_FILTER0::default()
        };
        // SAFETY: the row and all referenced buffers are live in this test.
        assert!(unsafe { row_matches(&row, &spec, &user_bytes) });
        conditions[2] = condition_remote_ip_v4(second);
        let duplicate_row = FWPM_FILTER0 {
            filterCondition: conditions.as_mut_ptr(),
            ..row
        };
        // SAFETY: the row still points to the live conditions array.
        assert!(!unsafe { row_matches(&duplicate_row, &spec, &user_bytes) });
        let duplicate = WfpFilterSpec {
            remote_ip_set: vec![first, first],
            ..spec.clone()
        };
        assert!(!supported(&duplicate));
        let mixed = WfpFilterSpec {
            remote_ip: Some(first),
            ..spec.clone()
        };
        assert!(!supported(&mixed));
        let singleton = WfpFilterSpec {
            remote_ip: None,
            remote_ip_set: vec![first],
            ..mixed
        };
        let mut native_projection = projected(&singleton);
        native_projection.remote_ip = Some(first);
        native_projection.remote_ip_set.clear();
        assert!(complete_set_matches(&[singleton], &[native_projection]));

        let mut mixed_row = projected(&spec);
        mixed_row.remote_ip_set_v6 = vec!["2001:db8::3".parse().expect("IPv6")];
        assert!(!complete_set_matches(&[spec.clone()], &[mixed_row]));
    }

    #[test]
    fn managed_static_ipv6_hosts_require_exact_128_bit_conditions() {
        let first = "2001:db8::1".parse::<Ipv6Addr>().expect("IPv6");
        let second = "2001:db8::2".parse::<Ipv6Addr>().expect("IPv6");
        let spec = WfpFilterSpec {
            layer: WfpLayerKey::AleAuthConnectV6,
            remote_ip: None,
            remote_ip_set_v6: vec![first, second],
            ..static_spec()
        };
        assert!(supported(&spec));
        let mut user_bytes = [1u8, 2, 3];
        let mut user = FWP_BYTE_BLOB {
            size: user_bytes.len() as u32,
            data: user_bytes.as_mut_ptr(),
        };
        let mut first_mask = FWP_V6_ADDR_AND_MASK {
            addr: first.octets(),
            prefixLength: 128,
        };
        let mut second_mask = FWP_V6_ADDR_AND_MASK {
            addr: second.octets(),
            prefixLength: 128,
        };
        let mut conditions = [
            condition_remote_subnet_v6(&mut second_mask),
            condition_user_id(&mut user),
            condition_remote_subnet_v6(&mut first_mask),
        ];
        let mut weight = spec.weight;
        let value = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight,
            },
        };
        let row = FWPM_FILTER0 {
            filterKey: filter_id_to_guid(spec.id),
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            subLayerKey: NRR_SUBLAYER_GUID,
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..FWPM_ACTION0::default()
            },
            flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
            weight: value,
            effectiveWeight: value,
            numFilterConditions: 3,
            filterCondition: conditions.as_mut_ptr(),
            ..FWPM_FILTER0::default()
        };
        // SAFETY: the row, masks and user descriptor remain live in this test.
        assert!(unsafe { row_matches(&row, &spec, &user_bytes) });
        first_mask.prefixLength = 64;
        let mut bad_conditions = [
            condition_remote_subnet_v6(&mut second_mask),
            condition_user_id(&mut user),
            condition_remote_subnet_v6(&mut first_mask),
        ];
        let bad_row = FWPM_FILTER0 {
            filterCondition: bad_conditions.as_mut_ptr(),
            ..row
        };
        // SAFETY: the row points to the live conditions and masks above.
        assert!(!unsafe { row_matches(&bad_row, &spec, &user_bytes) });
        let singleton = WfpFilterSpec {
            remote_ip_set_v6: vec![first],
            ..spec.clone()
        };
        let mut projection = projected(&singleton);
        projection.remote_ip_set_v6.clear();
        projection.remote_subnet_v6 = Some((first, 128));
        assert!(complete_set_matches(&[singleton], &[projection]));
        let mut mixed_projection = projected(&spec);
        mixed_projection.remote_ip = Some(Ipv4Addr::new(192, 0, 2, 1));
        assert!(!complete_set_matches(&[spec.clone()], &[mixed_projection]));
        assert!(!supported(&WfpFilterSpec {
            remote_ip: Some(Ipv4Addr::new(192, 0, 2, 1)),
            ..spec.clone()
        }));
        assert!(!supported(&WfpFilterSpec {
            remote_ip_set_v6: vec![first, first],
            ..spec.clone()
        }));
        assert!(!supported(&WfpFilterSpec {
            layer: WfpLayerKey::OutboundIpPacketV6,
            ..spec.clone()
        }));
        assert!(!supported(&WfpFilterSpec {
            remote_subnet_v6: Some((first, 64)),
            ..spec
        }));
    }

    #[test]
    fn managed_static_row_requires_exact_action_weight_and_conditions() {
        let spec = static_spec();
        let user_bytes = [1u8, 2, 3];
        let mut user = FWP_BYTE_BLOB {
            size: user_bytes.len() as u32,
            data: user_bytes.as_ptr() as *mut u8,
        };
        let mut conditions = [
            condition_remote_ip_v4(spec.remote_ip.expect("address")),
            condition_user_id(&mut user),
        ];
        let mut weight = spec.weight;
        let value = FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight,
            },
        };
        let mut row = FWPM_FILTER0 {
            filterKey: filter_id_to_guid(spec.id),
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: NRR_SUBLAYER_GUID,
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..FWPM_ACTION0::default()
            },
            flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
            weight: value,
            effectiveWeight: value,
            numFilterConditions: 2,
            filterCondition: conditions.as_mut_ptr(),
            ..FWPM_FILTER0::default()
        };
        // SAFETY: all pointers in the synthetic row refer to live local values.
        assert!(unsafe { row_matches(&row, &spec, &user_bytes) });
        row.flags = FWPM_FILTER_FLAGS(0);
        // SAFETY: the synthetic row and its nested values remain live.
        assert!(!unsafe { row_matches(&row, &spec, &user_bytes) });
        row.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        row.numFilterConditions = 1;
        // SAFETY: the synthetic row and its nested values remain live.
        assert!(!unsafe { row_matches(&row, &spec, &user_bytes) });
        row.numFilterConditions = 2;
        // SAFETY: the synthetic row and its nested values remain live.
        assert!(!unsafe { row_matches(&row, &spec, &[1, 2, 4]) });
    }
}
