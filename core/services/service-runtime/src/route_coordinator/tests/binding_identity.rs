use super::*;

/// Build a usable adapter whose connection name and driver description differ,
/// which is the case the offer ordering turns on.
fn named_adapter(friendly: &str, description: &str) -> nrr_platform_api::AdapterInfo {
    let mut info = adapter(friendly, 7, true, true, Some([10, 0, 0, 1]));
    info.friendly_name = friendly.to_string();
    info.description = description.to_string();
    info
}

/// When the bound tunnel is gone, what we offer instead is read as advice.
///
/// Every usable connection is still offered — we cannot know which one replaced
/// it, and guessing is what the ambiguous branch refuses to do — but for the
/// ADDITIONAL route the tunnel-looking ones go first. Ethernet and a VPN are not
/// equals there: one is what the rules were pointing at, the other is the link
/// those rules exist to route around, and a list that opens with the wrong one
/// invites the user to bind their main link as their tunnel.
#[test]
fn a_replacement_for_the_additional_route_leads_with_the_tunnels() {
    let infos = vec![
        named_adapter("Ethernet", "Ethernet Connection"),
        named_adapter("my-tunnel", "WireGuard Tunnel"),
    ];
    let offered = replacement_candidates(&infos, "secondary");
    assert_eq!(
        offered.len(),
        2,
        "nothing is removed — an unrecognised tunnel must still be offered",
    );
    assert_eq!(
        offered[0], "my-tunnel",
        "the connection that reads as a tunnel leads the offer",
    );
    assert_eq!(
        offered.last().map(String::as_str),
        Some("Ethernet"),
        "the main link is offered last, not first",
    );

    // The primary role has no such asymmetry: every usable connection is an
    // equally plausible main link, so the order is left as the OS gave it.
    let primary = replacement_candidates(&infos, "primary");
    assert_eq!(primary[0], "Ethernet", "the primary offer keeps OS order");
}

#[test]
fn a_tunnel_adapter_whose_mac_follows_its_guid_gets_no_anchor() {
    // Taken from a live run: TAP-Windows reported MAC 00:FF:AA:BB:CC:DD under
    // GUID {AABBCCDD-1111-2222-3333-444444444444}. The two rotate together on
    // every reconnect, so the MAC is not an identity of its own.
    let mut tap = adapter(
        "{AABBCCDD-1111-2222-3333-444444444444}",
        14,
        true,
        true,
        None,
    );
    tap.mac = Some([0x00, 0xFF, 0xAA, 0xBB, 0xCC, 0xDD]);
    tap.description = "TAP-Windows Adapter V9".into();
    assert_eq!(mac_anchor_id(&tap), None);
}

#[test]
fn a_physical_adapter_anchors_on_its_mac_and_is_found_by_it_after_a_guid_change() {
    let mut nic = adapter(
        "{282A0045-3DE1-4BFE-8296-B000D7F933ED}",
        18,
        true,
        true,
        None,
    );
    nic.mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0xAA]);
    nic.description = "Vendor PCI(e) Ethernet Controller".into();
    let anchor = mac_anchor_id(&nic).expect("a burned-in MAC is an anchor");
    assert_eq!(anchor, "win-mac:00-11-22-33-44-AA");

    // Same card, new GUID and new ifindex (came back on another port): the
    // anchor still names it, which is the whole point.
    let mut moved = adapter(
        "{99999999-0000-0000-0000-000000000000}",
        41,
        true,
        true,
        None,
    );
    moved.mac = nic.mac;
    assert!(adapter_binding_matches(&moved, &anchor));
    // A different card must not answer to it.
    let mut other = adapter(
        "{88888888-0000-0000-0000-000000000000}",
        42,
        true,
        true,
        None,
    );
    other.mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0xAB]);
    assert!(!adapter_binding_matches(&other, &anchor));
}

#[test]
fn a_virtual_software_adapter_gets_no_anchor() {
    let mut vswitch = adapter(
        "{11111111-0000-0000-0000-000000000000}",
        20,
        true,
        true,
        None,
    );
    vswitch.mac = Some([0x00, 0x15, 0x5D, 0x01, 0x02, 0x03]);
    vswitch.description = "Hyper-V Virtual Ethernet Adapter".into();
    assert_eq!(mac_anchor_id(&vswitch), None);
}

#[test]
fn the_mac_anchor_is_persisted_once_per_binding() {
    let api = Arc::new(MockWindowsApi::new());
    let mut nic = adapter("boundnic", 7, true, true, Some([10, 0, 0, 1]));
    nic.mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0xAA]);
    api.set_adapter_infos(vec![nic]);

    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named("S-ANCHOR", "win-adapter:boundnic", "desc boundnic");

    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&captured);
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    )
    .with_binding_anchor_persist(Arc::new(move |sid, role, anchor| {
        cap.lock().unwrap().push(format!("{sid}|{role}|{anchor}"));
    }));

    let _ = coord.resolve("S-ANCHOR");
    let _ = coord.resolve("S-ANCHOR");
    let c = captured.lock().unwrap();
    assert_eq!(
        *c,
        vec!["S-ANCHOR|secondary|win-mac:00-11-22-33-44-AA".to_string()],
        "the anchor is learned on resolve and written once, not every reconcile"
    );
}

#[test]
fn returning_to_a_previous_binding_relearns_its_mac_after_the_saved_anchor_was_seen() {
    use crate::per_sid_orchestrator::PerSidBinding;

    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&captured);
    let coord = coordinator(Arc::new(MockWindowsApi::new()), Arc::new(FakeRules::new()))
        .with_binding_anchor_persist(Arc::new(move |_, _, anchor| {
            cap.lock().unwrap().push(anchor.to_owned());
        }));
    let a = adapter("a", 7, true, true, Some([10, 0, 0, 1]));
    let b = adapter("b", 8, true, true, Some([10, 0, 0, 1]));
    let binding = |id: &str, known_stable_ids: Vec<String>| PerSidBinding {
        stable_id: format!("win-adapter:{id}"),
        display_name: String::new(),
        user_confirmed: true,
        known_stable_ids,
    };
    let anchor_a = mac_anchor_id(&a).expect("physical adapter A has an anchor");
    let anchor_b = mac_anchor_id(&b).expect("physical adapter B has an anchor");
    for (id, info, anchor) in [
        ("a", &a, &anchor_a),
        ("b", &b, &anchor_b),
        ("a", &a, &anchor_a),
    ] {
        let pending = binding(id, Vec::new());
        coord.remember_mac_anchor("S-RETURN", "secondary", &pending, info);
        coord.remember_mac_anchor("S-RETURN", "secondary", &pending, info);
        let saved = binding(id, vec![anchor.clone()]);
        coord.remember_mac_anchor("S-RETURN", "secondary", &saved, info);
        coord.remember_mac_anchor("S-RETURN", "secondary", &saved, info);
    }
    assert_eq!(
        *captured.lock().unwrap(),
        vec![anchor_a.clone(), anchor_b, anchor_a]
    );
}

#[test]
fn two_live_adapters_answering_to_the_saved_name_ask_the_user_instead_of_guessing() {
    use crate::ipc_handlers::event_bus::EventBus;
    use nrr_shared::ipc_payloads::StatusUpdateEvent;

    let api = Arc::new(MockWindowsApi::new());
    // Two usable adapters of the same family — the bound GUID is gone.
    let mut a = adapter("tap-a", 21, true, true, Some([10, 0, 0, 1]));
    a.description = "acme vpn adapter".into();
    a.friendly_name = "acme vpn adapter".into();
    let mut b = adapter("tap-b", 22, true, true, Some([10, 0, 0, 2]));
    b.description = "acme vpn adapter".into();
    b.friendly_name = "acme vpn adapter".into();
    api.set_adapter_infos(vec![a, b]);

    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named("S-AMBIG", "win-adapter:{gone}", "acme vpn adapter");

    let bus = Arc::new(EventBus::new());
    // The notice names this SID, so it is delivered to that principal;
    // an unnamed subscriber is shown machine-wide events only.
    let sub = bus
        .subscribe_as("test".into(), Some("S-AMBIG".into()), None)
        .subscription_id;
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    )
    .with_event_bus(Arc::clone(&bus));

    let r = coord.resolve("S-AMBIG");
    assert!(
        r.secondary.is_none(),
        "an ambiguous name must not be resolved by guessing"
    );
    // Re-resolving the same state must not re-publish.
    let _ = coord.resolve("S-AMBIG");

    let events = bus.peek_pending_for(&sub, 16);
    let published: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.event {
            StatusUpdateEvent::EnforcementStatusChanged {
                status,
                role,
                candidates,
                ..
            } => Some((status.clone(), role.clone(), candidates.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        published,
        vec![(
            "adapter-choice-needed".to_string(),
            "secondary".to_string(),
            vec![
                "acme vpn adapter".to_string(),
                "acme vpn adapter".to_string()
            ]
        )],
        "the choice is announced once, with the adapters to choose from"
    );
}

/// The vendor replaced its adapter outright: the bound GUID is gone and NO
/// live name answers for it. The field case is examplevpn switching from its
/// OpenVPN adapter to a WireGuard tunnel — a different device with a different
/// name, while the old one stays behind as a driver that will not start.
///
/// The cause cannot be known from here, but the answer is the same for every
/// cause: hand the choice back rather than going quiet at the exact moment
/// routing stops.
#[test]
fn a_bound_adapter_that_no_longer_exists_asks_the_user_instead_of_going_quiet() {
    use crate::ipc_handlers::event_bus::EventBus;
    use nrr_shared::ipc_payloads::StatusUpdateEvent;

    let api = Arc::new(MockWindowsApi::new());
    // What is left after the swap: the machine NIC and the new tunnel. Neither
    // shares a name with the binding.
    let mut nic = adapter("nic", 19, true, true, Some([192, 168, 0, 2]));
    nic.description = "Ethernet Controller".into();
    nic.friendly_name = "Ethernet".into();
    // The hard case: the replacement carries NOTHING of the vendor's name,
    // so no amount of token matching can tie it to the binding. A vendor
    // that keeps its brand (`acme_VPN`) is also offered for confirmation —
    // see the control test below.
    // No way out yet (its client has installed no route), so it cannot be
    // followed by itself and the choice goes back to the user.
    let mut tun = adapter("wg", 64, true, true, None);
    tun.description = "WireGuard Tunnel".into();
    tun.friendly_name = "Tunnel 1".into();
    // Our own fake-IP adapter is up too and must never be offered.
    let mut own = adapter("own", 70, true, true, Some([198, 18, 0, 1]));
    own.description = "Wintun Userspace Tunnel".into();
    own.friendly_name = nrr_shared::product_identity::TUN_ADAPTER_NAME.into();
    api.set_adapter_infos(vec![nic, tun, own]);

    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named(
        "S-GONE",
        "win-adapter:{aaaaaaaa-0000-0000-0000-000000000000}",
        "acme VPN 3.0 OpenVPN Adapter",
    );

    let bus = Arc::new(EventBus::new());
    let sub = bus
        .subscribe_as("test".into(), Some("S-GONE".into()), None)
        .subscription_id;
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    )
    .with_event_bus(Arc::clone(&bus))
    .with_gone_grace(std::time::Duration::ZERO);

    let r = coord.resolve("S-GONE");
    assert!(r.secondary.is_none(), "nothing to route through");
    // The steady state stays quiet: the same missing adapter must not
    // re-announce itself on every reconcile.
    let _ = coord.resolve("S-GONE");

    let published: Vec<_> = bus
        .peek_pending_for(&sub, 16)
        .iter()
        .filter_map(|e| match &e.event {
            StatusUpdateEvent::EnforcementStatusChanged {
                status,
                role,
                candidates,
                ..
            } => Some((status.clone(), role.clone(), candidates.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        published,
        vec![(
            "adapter-gone".to_string(),
            "secondary".to_string(),
            vec!["Tunnel 1".to_string(), "Ethernet".to_string()]
        )],
        "said once, every usable adapter is offered to choose from, and the \
         tunnel-looking one leads: for the ADDITIONAL route the main link is a \
         replacement the user should have to look past, not the first offered",
    );
}

/// The same missing adapter, told two ways. A device that is merely broken is
/// still on the machine, and the user's next step is to repair it rather than
/// to choose a replacement — so the two must not share a sentence.
#[test]
fn a_bound_adapter_whose_driver_will_not_start_is_reported_as_broken_not_gone() {
    use crate::ipc_handlers::event_bus::EventBus;
    use nrr_platform_api::device_status::{DeviceState, NetworkDeviceStatusPort};
    use nrr_shared::ipc_payloads::StatusUpdateEvent;

    struct Fixed(Option<DeviceState>);
    impl NetworkDeviceStatusPort for Fixed {
        fn device_state(&self, _adapter_guid: &str) -> Option<DeviceState> {
            self.0
        }
    }

    // Same world for every run: the bound adapter is absent from the
    // enumeration and nothing answers to its name.
    let statuses_after = |port: Option<Arc<dyn NetworkDeviceStatusPort>>,
                          grace: std::time::Duration|
     -> Vec<String> {
        let api = Arc::new(MockWindowsApi::new());
        let mut nic = adapter("nic", 19, true, true, Some([192, 168, 0, 2]));
        nic.description = "Ethernet Controller".into();
        nic.friendly_name = "Ethernet".into();
        api.set_adapter_infos(vec![nic]);
        let policy = Arc::new(FakePolicy::new());
        policy.bind_secondary_named(
            "S-BROKEN",
            "win-adapter:{aaaaaaaa-0000-0000-0000-000000000000}",
            "acme VPN 3.0 OpenVPN Adapter",
        );
        let bus = Arc::new(EventBus::new());
        let sub = bus
            .subscribe_as("test".into(), Some("S-BROKEN".into()), None)
            .subscription_id;
        let mut coord = coordinator_with_policy(
            Arc::clone(&api),
            Arc::new(FakeRules::new()),
            Arc::clone(&policy),
        )
        .with_event_bus(Arc::clone(&bus))
        .with_gone_grace(grace);
        if let Some(port) = port {
            coord = coord.with_device_status(port);
        }
        let _ = coord.resolve("S-BROKEN");
        bus.peek_pending_for(&sub, 16)
            .iter()
            .filter_map(|e| match &e.event {
                StatusUpdateEvent::EnforcementStatusChanged { status, role, .. }
                    if role == "secondary" =>
                {
                    Some(status.clone())
                }
                _ => None,
            })
            .collect()
    };
    let statuses = |port| statuses_after(port, std::time::Duration::ZERO);

    assert_eq!(
        statuses(Some(Arc::new(Fixed(Some(DeviceState::FailedToStart))))),
        vec!["adapter-failed".to_string()],
    );
    assert_eq!(
        statuses(Some(Arc::new(Fixed(Some(DeviceState::Disabled))))),
        vec!["secondary-down".to_string()],
        "switched off by the user is a link that is down, not a broken driver",
    );
    assert_eq!(
        statuses(Some(Arc::new(Fixed(Some(DeviceState::Absent))))),
        vec!["adapter-gone".to_string()],
    );
    // A platform with no mechanism, and a build with none wired, must keep the
    // wording they had rather than inventing an answer.
    assert_eq!(
        statuses(Some(Arc::new(Fixed(None)))),
        vec!["adapter-gone".to_string()],
    );
    assert_eq!(statuses(None), vec!["adapter-gone".to_string()]);

    // Switching an adapter off reads as "no such device" for a few seconds:
    // "removed" waits out the grace, shown meanwhile as not up; "switched off"
    // does not wait.
    let fresh = std::time::Duration::from_secs(60);
    assert_eq!(
        statuses_after(Some(Arc::new(Fixed(Some(DeviceState::Absent)))), fresh),
        vec!["secondary-down".to_string()],
    );
    assert_eq!(
        statuses_after(Some(Arc::new(Fixed(Some(DeviceState::Disabled)))), fresh),
        vec!["secondary-down".to_string()],
    );
}

/// Control for the test above, and the field case as it actually stands: the
/// vendor kept its brand in the connection name when it swapped transport.
/// The shared name is a suggestion, not proof that it is the same VPN.
#[test]
fn a_vendor_that_keeps_its_brand_across_a_transport_change_requires_confirmation() {
    use crate::ipc_handlers::event_bus::EventBus;
    use nrr_shared::ipc_payloads::StatusUpdateEvent;

    let api = Arc::new(MockWindowsApi::new());
    let mut nic = adapter("nic", 19, true, true, Some([192, 168, 0, 2]));
    nic.description = "Ethernet Controller".into();
    nic.friendly_name = "Ethernet".into();
    // OpenVPN adapter replaced by a WireGuard tunnel; only the brand survived.
    let mut tun = adapter("wg", 64, true, true, Some([10, 88, 0, 191]));
    tun.description = "WireGuard Tunnel".into();
    tun.friendly_name = "acme.name_VPN".into();
    api.set_adapter_infos(vec![nic, tun]);

    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named(
        "S-BRAND",
        "win-adapter:{aaaaaaaa-0000-0000-0000-000000000000}",
        "acme.name VPN 3.0 OpenVPN Adapter",
    );

    let bus = Arc::new(EventBus::new());
    let sub = bus
        .subscribe_as("test".into(), Some("S-BRAND".into()), None)
        .subscription_id;
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    )
    .with_event_bus(Arc::clone(&bus));

    assert!(
        coord.resolve("S-BRAND").secondary.is_none(),
        "the tunnel that kept the brand must not be adopted without confirmation",
    );
    // Only the role under test: the fixture binds no primary, and that
    // notice is a separate, correct statement about a different role.
    let statuses: Vec<String> = bus
        .peek_pending_for(&sub, 16)
        .iter()
        .filter_map(|e| match &e.event {
            StatusUpdateEvent::EnforcementStatusChanged { status, role, .. }
                if role == "secondary" =>
            {
                Some(status.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(statuses, vec!["adapter-choice-needed".to_string()]);
}

#[test]
fn a_binding_that_resolves_clears_the_standing_enforcement_notice() {
    use crate::ipc_handlers::event_bus::EventBus;
    use nrr_shared::ipc_payloads::StatusUpdateEvent;

    let api = Arc::new(MockWindowsApi::new());
    api.set_adapter_infos(vec![adapter("nic", 30, true, true, Some([10, 0, 0, 1]))]);
    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named("S-OK", "win-adapter:nic", "desc nic");

    let bus = Arc::new(EventBus::new());
    // The notice names this SID, so it is delivered to that principal;
    // an unnamed subscriber is shown machine-wide events only.
    let sub = bus
        .subscribe_as("test".into(), Some("S-OK".into()), None)
        .subscription_id;
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    )
    .with_event_bus(Arc::clone(&bus));

    let _ = coord.resolve("S-OK");
    let _ = coord.resolve("S-OK");
    let statuses: Vec<(String, String)> = bus
        .peek_pending_for(&sub, 16)
        .iter()
        .filter_map(|e| match &e.event {
            StatusUpdateEvent::EnforcementStatusChanged { status, role, .. } => {
                Some((role.clone(), status.clone()))
            }
            _ => None,
        })
        .collect();
    // The secondary resolves; this fixture has no primary and no OS default
    // route to derive one, so the two roles report independently — and each
    // reports once, however many times the reconcile runs.
    assert_eq!(
        statuses,
        vec![
            ("secondary".to_string(), "ok".to_string()),
            ("primary".to_string(), "no-primary-route".to_string()),
        ],
        "published on change only, per role"
    );
}

/// The push fires on change only, so a client that subscribes after it has
/// nothing pending; the standing state must still be readable, and only for
/// the user it is about.
#[test]
fn a_late_subscriber_reads_the_standing_status_instead_of_waiting_for_a_change() {
    use crate::ipc_handlers::event_bus::EventBus;
    use nrr_shared::ipc_payloads::{EnforcementStatusDto, StatusUpdateEvent};

    let api = Arc::new(MockWindowsApi::new());
    api.set_adapter_infos(vec![adapter("nic", 30, true, true, Some([10, 0, 0, 1]))]);
    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named("S-LATE", "win-adapter:nic", "desc nic");
    let bus = Arc::new(EventBus::new());
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    )
    .with_event_bus(Arc::clone(&bus));
    let _ = coord.resolve("S-LATE");

    let late = bus
        .subscribe_as("late".into(), Some("S-LATE".into()), None)
        .subscription_id;
    let _ = coord.resolve("S-LATE");
    assert!(
        !bus.peek_pending_for(&late, 16)
            .iter()
            .any(|e| matches!(e.event, StatusUpdateEvent::EnforcementStatusChanged { .. })),
        "positive control: nothing changed, so nothing is pushed to the late subscriber"
    );

    let report = |status: &str, role: &str| EnforcementStatusDto {
        status: status.into(),
        role: role.into(),
        candidates: Vec::new(),
        since_unix_ms: None,
        quiet: false,
    };
    let board = coord.enforcement_status();
    let standing = board.for_principal("S-LATE");
    assert!(
        standing.iter().all(|r| r.since_unix_ms.is_some()),
        "a standing report says since when: {standing:?}"
    );
    assert_eq!(
        standing
            .into_iter()
            .map(|r| EnforcementStatusDto {
                since_unix_ms: None,
                ..r
            })
            .collect::<Vec<_>>(),
        vec![
            report("no-primary-route", "primary"),
            report("ok", "secondary"),
        ]
    );
    assert!(
        board.for_principal("S-OTHER").is_empty(),
        "another user's state is not this one's"
    );
}

/// "No settings yet" is reported for no single role, so no role's `ok` ends
/// it; getting past it has to, or the notice and the snapshot entry outlive it.
#[test]
fn a_policy_that_appears_ends_the_machine_wide_no_policy_report() {
    use crate::ipc_handlers::event_bus::EventBus;
    use nrr_shared::ipc_payloads::StatusUpdateEvent;

    let api = Arc::new(MockWindowsApi::new());
    api.set_adapter_infos(vec![adapter("nic", 30, true, true, Some([10, 0, 0, 1]))]);
    let policy = Arc::new(FakePolicy::new());
    let bus = Arc::new(EventBus::new());
    let sub = bus
        .subscribe_as("test".into(), Some("S-NEW".into()), None)
        .subscription_id;
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    )
    .with_event_bus(Arc::clone(&bus));

    let _ = coord.resolve("S-NEW");
    policy.bind_secondary_named("S-NEW", "win-adapter:nic", "desc nic");
    let _ = coord.resolve("S-NEW");
    let _ = coord.resolve("S-NEW");

    let machine_wide: Vec<String> = bus
        .peek_pending_for(&sub, 16)
        .iter()
        .filter_map(|e| match &e.event {
            StatusUpdateEvent::EnforcementStatusChanged { status, role, .. } if role.is_empty() => {
                Some(status.clone())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        machine_wide,
        vec!["no-policy".to_string(), "ok".to_string()]
    );
    assert_eq!(
        coord.enforcement_status().status_of("S-NEW", "").as_deref(),
        Some("ok")
    );
}

#[test]
fn found_but_down_bound_adapter_does_not_heal_to_same_name_sibling() {
    // the bound GUID is still ENUMERATED but DOWN (a GUID-churning
    // VPN can leave a stale/down TAP instance visible while the freshly-connected
    // one carries traffic). A matching name does not establish ownership.
    let api = Arc::new(MockWindowsApi::new());
    // `down` = the bound (present-but-down) instance; `sibling` = a live
    // same-family adapter whose version token differs.
    let mut down = adapter("oldtap", 1, false, false, None);
    down.description = "examplevpn vpn 3.0 adapter".into();
    down.friendly_name = down.description.clone();
    let mut sibling = adapter("newtap", 2, true, true, Some([10, 0, 0, 1]));
    sibling.description = "examplevpn vpn adapter".into();
    sibling.friendly_name = sibling.description.clone();
    api.set_adapter_infos(vec![down, sibling]);

    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named("S-DOWN", "win-adapter:oldtap", "examplevpn vpn 3.0 adapter");

    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&captured);
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    )
    .with_binding_heal_persist(Arc::new(move |sid, role, id, name| {
        cap.lock()
            .unwrap()
            .push(format!("{sid}|{role}|{id}|{name}"));
    }));

    let r = coord.resolve("S-DOWN");
    assert!(
        r.secondary.is_none(),
        "a present-but-down binding must not move to a same-name sibling"
    );
    let c = captured.lock().unwrap();
    assert!(c.is_empty(), "the sibling id must not be persisted");
}

#[test]
fn a_down_primary_does_not_move_to_another_adapter_with_the_same_name() {
    let api = Arc::new(MockWindowsApi::new());
    let mut selected = adapter("selected", 1, false, false, None);
    selected.friendly_name = "Office link".into();
    selected.description = "Office network adapter".into();
    let mut other = adapter("other", 2, true, true, Some([192, 0, 2, 1]));
    other.friendly_name = "Office link".into();
    other.description = "Office network adapter".into();
    let infos = vec![selected, other];
    api.set_adapter_infos(infos.clone());
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&captured);
    let coord =
        coordinator_with_policy(api, Arc::new(FakeRules::new()), Arc::new(FakePolicy::new()))
            .with_binding_heal_persist(Arc::new(move |_, role, id, _| {
                seen.lock().unwrap().push(format!("{role}|{id}"));
            }));
    let binding = crate::per_sid_orchestrator::PerSidBinding {
        stable_id: "win-adapter:selected".into(),
        display_name: "Office link".into(),
        user_confirmed: true,
        known_stable_ids: Vec::new(),
    };

    assert!(
        coord
            .resolve_binding_target("S-PRIMARY", &binding, None, &infos, "primary", None)
            .is_none(),
        "a matching name does not authorize changing the primary"
    );
    assert!(
        captured.lock().unwrap().is_empty(),
        "the other adapter must not be persisted"
    );
}

#[test]
fn a_primary_recovers_the_same_physical_adapter_by_its_mac_anchor() {
    let api = Arc::new(MockWindowsApi::new());
    let mut original = adapter("original", 1, false, false, None);
    original.mac = Some([0x00, 0x11, 0x22, 0x33, 0x44, 0xAA]);
    let mut restored = adapter("restored", 2, true, true, Some([192, 0, 2, 1]));
    restored.mac = original.mac;
    let infos = vec![original, restored];
    api.set_adapter_infos(infos.clone());
    let coord =
        coordinator_with_policy(api, Arc::new(FakeRules::new()), Arc::new(FakePolicy::new()));
    let binding = crate::per_sid_orchestrator::PerSidBinding {
        stable_id: "win-adapter:original".into(),
        display_name: "Original provider".into(),
        user_confirmed: true,
        known_stable_ids: vec!["win-mac:00-11-22-33-44-AA".into()],
    };

    let target = coord.resolve_binding_target("S-PRIMARY", &binding, None, &infos, "primary", None);
    assert_eq!(target.map(|target| target.interface_index), Some(2));
}

/// The GUI decides "adapter not found" with its own copy of the name matcher,
/// and a copy that lagged behind this one told a user their re-matched VPN was
/// gone. The token list is the part that drifts silently.
#[test]
#[allow(clippy::expect_used)]
fn the_gui_name_matcher_ignores_the_same_generic_words_as_the_service() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../apps/desktop/qml/lib/pure.js");
    let source = std::fs::read_to_string(&path).expect("pure.js is readable");
    let body = source
        .split("var ADAPTER_GENERIC_NAME_TOKENS = [")
        .nth(1)
        .and_then(|rest| rest.split(']').next())
        .expect("pure.js declares ADAPTER_GENERIC_NAME_TOKENS");
    let gui: Vec<&str> = body
        .split(',')
        .map(|t| t.trim().trim_matches('"'))
        .filter(|t| !t.is_empty())
        .collect();
    assert_eq!(gui, super::binding_resolver::GENERIC_NAME_TOKENS);
}

#[test]
fn a_stale_binding_never_heals_to_another_clients_tunnel_on_the_same_driver() {
    // Two clients ship the stock TAP driver, so their descriptions agree. The
    // user's tunnel is down; the one that is up belongs to an employer.
    let api = Arc::new(MockWindowsApi::new());
    let mut theirs = adapter("employer", 2, true, true, Some([10, 9, 0, 1]));
    theirs.description = "TAP-Windows Adapter V9".into();
    theirs.friendly_name = "Corp Connection".into();
    api.set_adapter_infos(vec![theirs]);
    api.set_route_table(Vec::new());

    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named("S-TAP", "win-adapter:gone", "TAP-Windows Adapter V9");
    let healed: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&healed);
    let coord = coordinator_with_policy(api, Arc::new(FakeRules::new()), policy)
        .with_binding_heal_persist(Arc::new(move |_, _, id, _| {
            seen.lock().unwrap().push(id.to_string());
        }));

    assert!(
        coord.resolve("S-TAP").secondary.is_none(),
        "the employer's tunnel must not be adopted"
    );
    assert!(healed.lock().unwrap().is_empty(), "nothing is persisted");
}

fn choice_notices(
    bus: &crate::ipc_handlers::event_bus::EventBus,
    sub: &str,
) -> Vec<(String, Vec<String>)> {
    use nrr_shared::ipc_payloads::StatusUpdateEvent;
    bus.peek_pending_for(sub, 16)
        .iter()
        .filter_map(|e| match &e.event {
            StatusUpdateEvent::EnforcementStatusChanged {
                status,
                role,
                candidates,
                ..
            } if role == "secondary" => Some((status.clone(), candidates.clone())),
            _ => None,
        })
        .collect()
}

#[test]
fn an_employers_tunnel_sharing_one_vendor_word_is_offered_not_adopted() {
    use crate::ipc_handlers::event_bus::EventBus;

    let api = Arc::new(MockWindowsApi::new());
    let mut theirs = adapter("employer", 2, true, true, Some([10, 9, 0, 1]));
    theirs.description = "Cisco AnyConnect VPN Virtual Miniport Adapter".into();
    theirs.friendly_name = "Cisco AnyConnect VPN Connection".into();
    api.set_adapter_infos(vec![theirs]);
    api.set_route_table(Vec::new());

    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named("S-CISCO", "win-adapter:gone", "AnyConnect VPN");
    let bus = Arc::new(EventBus::new());
    let sub = bus
        .subscribe_as("test".into(), Some("S-CISCO".into()), None)
        .subscription_id;
    let coord = coordinator_with_policy(api, Arc::new(FakeRules::new()), policy)
        .with_event_bus(Arc::clone(&bus));

    assert!(coord.resolve("S-CISCO").secondary.is_none());
    assert_eq!(
        choice_notices(&bus, &sub),
        vec![(
            "adapter-choice-needed".to_string(),
            vec!["Cisco AnyConnect VPN Connection".to_string()]
        )],
        "the user is told which tunnel was refused"
    );
}

#[test]
fn a_stock_driver_only_match_asks_the_user_instead_of_failing_closed_silently() {
    use crate::ipc_handlers::event_bus::EventBus;

    let api = Arc::new(MockWindowsApi::new());
    let mut mine = adapter("mine", 3, true, true, Some([10, 8, 0, 1]));
    mine.description = "Wintun Userspace Tunnel".into();
    mine.friendly_name = "OpenVPN Wintun".into();
    api.set_adapter_infos(vec![mine]);
    api.set_route_table(Vec::new());

    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named("S-STOCK", "win-adapter:gone", "OpenVPN Wintun");
    let bus = Arc::new(EventBus::new());
    let sub = bus
        .subscribe_as("test".into(), Some("S-STOCK".into()), None)
        .subscription_id;
    let coord = coordinator_with_policy(api, Arc::new(FakeRules::new()), policy)
        .with_event_bus(Arc::clone(&bus));

    assert!(coord.resolve("S-STOCK").secondary.is_none());
    let notices = choice_notices(&bus, &sub);
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].0, "adapter-choice-needed");
    assert_eq!(notices[0].1, vec!["OpenVPN Wintun".to_string()]);
}

/// A connection the user renamed keeps its binding by id, and the stored name
/// follows the rename. If the id later changes, the name can suggest a
/// replacement but cannot authorize switching to it without the user.
#[test]
fn a_renamed_adapter_needs_confirmation_after_its_id_changes() {
    let api = Arc::new(MockWindowsApi::new());
    let renamed = |seed: &str, idx: u32| {
        let mut info = adapter(seed, idx, true, true, Some([10, 0, 0, 1]));
        info.friendly_name = "Branch".into();
        info.description = "Zeta Secure Adapter".into();
        info
    };
    api.set_adapter_infos(vec![renamed("aaa", 3)]);

    let policy = Arc::new(FakePolicy::new());
    policy.bind_secondary_named("S-REN", "win-adapter:aaa", "Office");

    let persisted: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (cap, store) = (Arc::clone(&persisted), Arc::clone(&policy));
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    )
    .with_binding_heal_persist(Arc::new(move |sid, role, id, name| {
        cap.lock()
            .unwrap()
            .push(format!("{sid}|{role}|{id}|{name}"));
        store.bind_secondary_named(sid, id, name);
    }));

    assert!(coord.resolve("S-REN").secondary.is_some(), "bound by id");
    let _ = coord.resolve("S-REN");
    assert_eq!(
        *persisted.lock().unwrap(),
        vec!["S-REN|secondary|win-adapter:aaa|Branch".to_string()],
        "the new name is stored once, under the same id"
    );

    // Reinstalled: a new id, the same connection name.
    api.set_adapter_infos(vec![renamed("bbb", 4)]);
    assert!(
        coord.resolve("S-REN").secondary.is_none(),
        "the same name does not authorize a different adapter"
    );
}
