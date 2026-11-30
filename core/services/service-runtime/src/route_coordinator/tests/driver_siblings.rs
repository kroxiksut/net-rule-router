//! A dead bound adapter must not cause the additional connection to move to
//! another VPN merely because it uses the same driver or is the only tunnel.

use super::*;
use crate::ipc_handlers::event_bus::EventBus;
use nrr_shared::ipc_payloads::StatusUpdateEvent;

fn tap(seed: &str, idx: u32, up: bool, number: u32) -> nrr_platform_api::AdapterInfo {
    let mut info = if up {
        adapter(seed, idx, true, true, Some([10, 8, 0, idx as u8]))
    } else {
        adapter(seed, idx, false, false, None)
    };
    info.friendly_name = format!("Ethernet {number}");
    info.description = format!("TAP-Windows Adapter V9 #{number}");
    info
}

fn nic() -> nrr_platform_api::AdapterInfo {
    let mut info = adapter("nic", 30, true, true, Some([192, 168, 0, 1]));
    info.friendly_name = "Ethernet".into();
    info.description = "Example PCIe GbE Controller".into();
    info
}

/// The VPN vendor's own adapter, on a driver of its own.
fn vendor(seed: &str, idx: u32, up: bool) -> nrr_platform_api::AdapterInfo {
    let mut info = if up {
        adapter(seed, idx, true, true, Some([10, 91, 0, 1]))
    } else {
        adapter(seed, idx, false, false, None)
    };
    info.friendly_name = "Example VPN OpenVPN Adapter".into();
    info.description = "Example VPN 3.0 OpenVPN Adapter".into();
    info
}

/// Status and candidates of each notice about the additional route; a move
/// of the route reads as `additional-connection-moved` with the new name.
type Notices = Vec<(String, Vec<String>)>;

/// What the additional route's notices said over two passes, every heal
/// written meanwhile, and whether the first pass routed.
fn secondary_notices(
    infos: Vec<nrr_platform_api::AdapterInfo>,
    bind: impl FnOnce(&FakePolicy),
) -> (Notices, Vec<String>, bool) {
    let api = Arc::new(MockWindowsApi::new());
    api.set_adapter_infos(infos);
    let policy = Arc::new(FakePolicy::new());
    bind(&policy);
    let bus = Arc::new(EventBus::new());
    let sub = bus
        .subscribe_as("test".into(), Some("S-TAP".into()), None)
        .subscription_id;
    let healed: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&healed);
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    )
    .with_event_bus(Arc::clone(&bus))
    .with_gone_grace(std::time::Duration::ZERO)
    .with_binding_heal_persist(Arc::new(move |_, role, id, _| {
        seen.lock().unwrap().push(format!("{role}|{id}"));
    }));
    let routed = coord.resolve("S-TAP").secondary.is_some();
    let _ = coord.resolve("S-TAP");
    let notices = bus
        .peek_pending_for(&sub, 32)
        .iter()
        .filter_map(|e| match &e.event {
            StatusUpdateEvent::EnforcementStatusChanged {
                status,
                role,
                candidates,
                ..
            } if role == "secondary" => Some((status.clone(), candidates.clone())),
            StatusUpdateEvent::AdditionalConnectionMoved { adapter_name, .. } => Some((
                "additional-connection-moved".to_string(),
                vec![adapter_name.clone()],
            )),
            _ => None,
        })
        .collect();
    let healed = healed.lock().unwrap().clone();
    (notices, healed, routed)
}

fn bound_to_tap3(policy: &FakePolicy) {
    policy.bind_secondary_named("S-TAP", "win-adapter:tap3", "Ethernet 3");
}

#[test]
fn unrelated_live_tunnel_does_not_replace_a_down_secondary() {
    let (notices, healed, routed) = secondary_notices(
        vec![tap("tap3", 3, false, 3), nic(), vendor("vendor", 52, true)],
        bound_to_tap3,
    );
    assert!(!routed, "an unrelated tunnel must not become Secondary");
    assert!(
        healed.is_empty(),
        "the chosen binding must not change: {healed:?}"
    );
    assert!(
        notices
            .iter()
            .any(|(status, _)| status == "adapter-choice-needed"),
        "the user must be offered a choice: {notices:?}",
    );
}

#[test]
fn another_vpn_on_the_same_driver_does_not_replace_a_down_secondary() {
    let (notices, healed, routed) = secondary_notices(
        vec![tap("tap3", 3, false, 3), nic(), tap("tap5", 5, true, 5)],
        bound_to_tap3,
    );
    assert!(
        !routed,
        "sharing a driver does not establish tunnel ownership"
    );
    assert!(
        healed.is_empty(),
        "the chosen binding must not change: {healed:?}"
    );
    assert!(
        notices
            .iter()
            .any(|(status, _)| status == "adapter-choice-needed"),
        "the user must be offered a choice: {notices:?}",
    );
}

#[test]
fn a_namesake_vpn_does_not_replace_a_down_secondary() {
    let (notices, healed, routed) = secondary_notices(
        vec![vendor("old", 3, false), nic(), vendor("other", 52, true)],
        |policy| {
            policy.bind_secondary_named("S-TAP", "win-adapter:old", "Example VPN OpenVPN Adapter");
        },
    );
    assert!(
        !routed,
        "a matching name does not establish tunnel ownership"
    );
    assert!(
        healed.is_empty(),
        "the chosen binding must not change: {healed:?}"
    );
    assert!(
        notices
            .iter()
            .any(|(status, _)| status == "adapter-choice-needed"),
        "the user must be offered a choice: {notices:?}",
    );
}

#[test]
fn historical_guessed_tunnel_is_not_used_when_current_secondary_is_missing() {
    let api = Arc::new(MockWindowsApi::new());
    let infos = vec![vendor("other", 52, true), nic()];
    api.set_adapter_infos(infos.clone());
    let coord =
        coordinator_with_policy(api, Arc::new(FakeRules::new()), Arc::new(FakePolicy::new()));
    let binding = crate::per_sid_orchestrator::PerSidBinding {
        stable_id: "win-adapter:missing".into(),
        display_name: "Ethernet 3".into(),
        user_confirmed: true,
        known_stable_ids: vec!["win-adapter:other".into()],
    };
    assert!(
        coord
            .resolve_binding_target("S-TAP", &binding, None, &infos, "secondary", None)
            .is_none(),
        "an automatically recorded historical adapter must not replace the current binding"
    );
}

/// Forty idle copies of one driver, the VPN up on one of them: the same answer
/// however many dead copies surround the live one.
#[test]
fn a_bound_copy_among_many_dead_ones_does_not_adopt_the_live_copy() {
    let mut infos: Vec<_> = (2..=40)
        .map(|n| tap(&format!("tap{n}"), n, false, n))
        .collect();
    infos[20] = tap("tap22", 22, true, 22);
    infos.push(nic());
    let (_, healed, routed) = secondary_notices(infos, bound_to_tap3);
    assert!(!routed);
    assert!(healed.is_empty());
}

/// Two live copies: which of them is the user's is not ours to guess, so the
/// user is asked between the two by name.
#[test]
fn two_live_copies_of_the_driver_are_not_guessed_between() {
    let (notices, healed, routed) = secondary_notices(
        vec![
            tap("tap3", 3, false, 3),
            tap("tap5", 5, true, 5),
            tap("tap7", 7, true, 7),
        ],
        bound_to_tap3,
    );
    let asked = (
        "adapter-choice-needed".to_string(),
        vec!["Ethernet 5".to_string(), "Ethernet 7".to_string()],
    );
    assert!(notices.contains(&asked), "{notices:?}");
    assert!(
        notices
            .iter()
            .all(|(status, _)| status != "additional-connection-moved"),
        "{notices:?}"
    );
    assert!(!routed);
    assert!(healed.is_empty());
}

/// The field machine: forty dead copies of the stock driver, the route bound
/// to one of them, and the VPN up on its vendor's own adapter — another
/// driver. The user chooses whether that adapter is the intended connection.
#[test]
fn another_driver_is_offered_but_not_adopted_from_a_dead_tap() {
    let mut infos: Vec<_> = (2..=40)
        .map(|n| tap(&format!("tap{n}"), n, false, n))
        .collect();
    infos.push(nic());
    infos.push(vendor("vendor", 52, true));
    let (notices, healed, routed) = secondary_notices(infos, bound_to_tap3);
    assert!(!routed);
    assert!(healed.is_empty());
    let choice = (
        "adapter-choice-needed".to_string(),
        vec!["Example VPN OpenVPN Adapter".to_string()],
    );
    assert!(notices.contains(&choice), "{notices:?}");
}

/// The bound adapter is not merely down but gone from the machine, and the
/// another tunnel is up: the user decides whether it is a replacement.
#[test]
fn another_tunnel_is_offered_but_not_adopted_when_binding_is_gone() {
    let (notices, healed, routed) =
        secondary_notices(vec![nic(), vendor("vendor", 52, true)], |policy| {
            policy.bind_secondary_named("S-TAP", "win-adapter:{gone}", "Ethernet 3");
        });
    assert!(!routed);
    assert!(healed.is_empty());
    assert!(
        notices
            .iter()
            .any(|(status, _)| status == "adapter-choice-needed"),
        "{notices:?}"
    );
}

#[test]
fn two_live_tunnels_are_not_guessed_between() {
    let mut wg = adapter("wg", 9, true, true, Some([10, 9, 0, 1]));
    wg.friendly_name = "wg-home".into();
    wg.description = "WireGuard Tunnel".into();
    let (notices, healed, routed) = secondary_notices(
        vec![
            tap("tap3", 3, false, 3),
            nic(),
            wg,
            vendor("vendor", 52, true),
        ],
        bound_to_tap3,
    );
    assert_eq!(
        notices,
        vec![(
            "adapter-choice-needed".to_string(),
            vec![
                "wg-home".to_string(),
                "Example VPN OpenVPN Adapter".to_string()
            ]
        )],
    );
    assert!(!routed);
    assert!(healed.is_empty());
}

/// An employer's tunnel is up beside the user's VPN that is off: the route
/// is not moved onto it, the VPN being off is all that is said.
#[test]
fn a_corporate_tunnel_is_never_taken_for_the_additional_connection() {
    let mut corporate = adapter("corp", 9, true, true, Some([10, 9, 0, 1]));
    corporate.friendly_name = "Ethernet 9".into();
    corporate.description = "FortiClient SSL VPN Virtual Ethernet Adapter".into();
    let (notices, healed, routed) = secondary_notices(
        vec![tap("tap3", 3, false, 3), nic(), corporate],
        bound_to_tap3,
    );
    assert_eq!(notices, vec![("secondary-down".to_string(), Vec::new())]);
    assert!(!routed);
    assert!(
        healed.iter().all(|h| !h.starts_with("secondary|")),
        "{healed:?}"
    );
}

#[test]
fn the_main_link_is_never_proposed_for_the_additional_route() {
    let (notices, _, _) = secondary_notices(
        vec![tap("tap3", 3, false, 3), tap("tap5", 5, true, 5)],
        |policy| {
            bound_to_tap3(policy);
            policy.bind_primary("S-TAP", "win-adapter:tap5");
        },
    );
    assert_eq!(notices, vec![("secondary-down".to_string(), Vec::new())]);
}

/// A user whose main connection is itself a tunnel-named link: the dead
/// additional binding never moves onto their uplink, whatever it is called.
#[test]
fn the_main_link_is_never_taken_for_the_additional_connection() {
    let mut uplink = adapter("pppoe", 7, true, true, Some([203, 0, 113, 1]));
    uplink.friendly_name = "Provider VPN".into();
    uplink.description = "WAN Miniport (PPPOE)".into();
    let (notices, healed, routed) =
        secondary_notices(vec![tap("tap3", 3, false, 3), uplink], |policy| {
            bound_to_tap3(policy);
            policy.bind_primary("S-TAP", "win-adapter:pppoe");
        });
    assert_eq!(notices, vec![("secondary-down".to_string(), Vec::new())]);
    assert!(!routed);
    // The main binding may learn its connection name; the additional one stays.
    assert!(
        healed.iter().all(|h| !h.starts_with("secondary|")),
        "{healed:?}"
    );
}

/// The bound copy is down and two live adapters answer to its saved name:
/// "choose" alone, not "choose" and "not up" taking turns on every pass.
#[test]
fn a_down_binding_with_two_namesakes_asks_once_and_stays_asked() {
    let mut down = adapter("old", 1, false, false, None);
    down.friendly_name = "acme vpn adapter".into();
    down.description = "acme vpn adapter".into();
    let mut a = adapter("tap-a", 21, true, true, Some([10, 0, 0, 1]));
    a.friendly_name = "acme vpn adapter".into();
    a.description = "acme vpn adapter".into();
    let mut b = adapter("tap-b", 22, true, true, Some([10, 0, 0, 2]));
    b.friendly_name = "acme vpn adapter".into();
    b.description = "acme vpn adapter".into();
    let (notices, healed, _) = secondary_notices(vec![down, a, b], |policy| {
        policy.bind_secondary_named("S-TAP", "win-adapter:old", "acme vpn adapter");
    });
    assert_eq!(
        notices,
        vec![(
            "adapter-choice-needed".to_string(),
            vec![
                "acme vpn adapter".to_string(),
                "acme vpn adapter".to_string()
            ]
        )],
    );
    assert!(healed.is_empty());
}

/// Windows names connections by itself, in the system language, with a number:
/// two of them share every word but the number, which says nothing about
/// whose they are.
#[test]
fn connection_names_windows_made_up_never_answer_to_each_other() {
    for (saved, live) in [
        (
            "Подключение по локальной сети 12",
            "Подключение по локальной сети 25",
        ),
        (
            "Подключение по локальной сети* 1",
            "Подключение по локальной сети* 2",
        ),
        ("Беспроводная сеть 2", "Беспроводная сеть 3"),
        (
            "Сетевое подключение Bluetooth",
            "Сетевое подключение Bluetooth 2",
        ),
        ("Local Area Connection* 1", "Local Area Connection* 2"),
        ("Wi-Fi", "Wi-Fi 2"),
    ] {
        assert!(
            !description_matches_display_name(live, saved),
            "{live:?} must not answer to {saved:?}",
        );
    }
    // A vendor word still matches, whatever the case of its letters.
    assert!(description_matches_display_name(
        "ПРИМЕРВПН 3.0 Адаптер",
        "ПримерВПН Адаптер"
    ));
}

#[test]
fn a_stale_binding_never_heals_to_another_numbered_local_connection() {
    // A plain network card, so only the name could tie it to the binding.
    let mut other = adapter("{other}", 25, true, true, Some([10, 0, 0, 25]));
    other.friendly_name = "Подключение по локальной сети 25".into();
    other.description = "Example PCIe GbE Controller #2".into();
    let (notices, healed, routed) = secondary_notices(vec![other], |policy| {
        policy.bind_secondary_named(
            "S-TAP",
            "win-adapter:{gone}",
            "Подключение по локальной сети 12",
        );
    });
    assert!(healed.is_empty(), "no heal by words Windows made up");
    assert!(!routed);
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].0, "adapter-gone");
}

/// Whoever reads a field archive learns why the heal did nothing: how many
/// adapters answered to the saved name and how many were someone else's.
#[test]
fn the_down_binding_log_line_counts_namesakes_and_refusals() {
    if in_route_log_test_child(concat!(
        "route_coordinator::tests::driver_siblings::",
        "the_down_binding_log_line_counts_namesakes_and_refusals"
    )) {
        assert_down_binding_log_lines(false);
    }
}

#[test]
fn the_down_binding_warning_survives_a_background_resolve_reaching_it_first() {
    if in_route_log_test_child(concat!(
        "route_coordinator::tests::driver_siblings::",
        "the_down_binding_warning_survives_a_background_resolve_reaching_it_first"
    )) {
        assert_down_binding_log_lines(true);
    }
}

fn in_route_log_test_child(test: &str) -> bool {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    const CHILD: &str = "NRR_ROUTE_LOG_TEST_CHILD";
    if std::env::var(CHILD).as_deref() == Ok(test) {
        return true;
    }
    let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", test, "--nocapture"])
        .env(CHILD, test)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start isolated routing log test");
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("check isolated routing log test") {
            let output = child.wait_with_output().expect("read isolated test result");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                status.success() && stdout.contains("test result: ok. 1 passed;"),
                "isolated routing log test failed: {status}\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return false;
        }
        if start.elapsed() >= Duration::from_secs(10) {
            let _ = child.kill();
            child
                .wait()
                .expect("reap timed-out isolated routing log test");
            panic!("isolated routing log test timed out");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn assert_down_binding_log_lines(background_first: bool) {
    use tracing_subscriber::layer::SubscriberExt;

    let api = Arc::new(MockWindowsApi::new());
    api.set_adapter_infos(vec![tap("tap3", 3, false, 3), nic()]);
    let policy = Arc::new(FakePolicy::new());
    bound_to_tap3(&policy);
    const BACKGROUND_SID: &str = "S-ROUTE-LOG-BACKGROUND";
    if background_first {
        policy.bind_secondary_named(BACKGROUND_SID, "win-adapter:tap3", "Ethernet 3");
    }
    let coord = coordinator_with_policy(
        Arc::clone(&api),
        Arc::new(FakeRules::new()),
        Arc::clone(&policy),
    );
    let dir = tempfile::TempDir::new().expect("temp dir");
    let writer = Arc::new(nrr_diagnostics::LogWriter::open(
        nrr_diagnostics::LogWriterConfig::new(dir.path()),
    ));
    let subscriber =
        tracing_subscriber::registry().with(nrr_diagnostics::NdjsonTracingLayer::new(writer));
    // Match the service's process-wide subscriber. Scoped dispatchers can
    // leave the shared callsite cache disabled if another test thread hits
    // this warning first. Only the isolated child installs this subscriber.
    tracing::subscriber::set_global_default(subscriber).expect("install logging in test child");
    if background_first {
        std::thread::scope(|scope| {
            scope
                .spawn(|| assert!(coord.resolve(BACKGROUND_SID).secondary.is_none()))
                .join()
                .expect("background resolver");
        });
    }
    assert!(coord.resolve("S-TAP").secondary.is_none());
    assert!(
        coord
            .not_usable_logged
            .lock()
            .expect("warning latch")
            .contains_key("S-TAP|secondary"),
        "the foreground resolver reached the down-binding warning"
    );
    let mut lines = Vec::new();
    for entry in std::fs::read_dir(dir.path()).expect("logs dir") {
        let text = std::fs::read_to_string(entry.expect("entry").path()).expect("read");
        lines.extend(
            text.lines()
                .filter(|l| l.contains("diag.event.route-binding-down-no-heal"))
                .map(str::to_owned),
        );
    }
    let foreground_lines: Vec<_> = lines
        .iter()
        .filter(|line| line.contains(r#""principal":"S-TAP""#))
        .collect();
    assert_eq!(foreground_lines.len(), 1, "{lines:?}");
    assert_eq!(
        lines.len(),
        if background_first { 2 } else { 1 },
        "{lines:?}"
    );
    if background_first {
        assert!(
            lines.iter().any(|line| line.contains(BACKGROUND_SID)),
            "{lines:?}"
        );
    }
    for line in &lines {
        for field in ["name_matched", "refused_foreign"] {
            assert!(line.contains(field), "{field} missing: {line}");
        }
    }
}
