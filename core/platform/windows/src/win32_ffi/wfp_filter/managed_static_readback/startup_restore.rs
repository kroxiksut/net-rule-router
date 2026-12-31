use super::*;

/// A point-in-time observation. Both outcomes require the complete boot guard.
/// A missing set must be checked again inside the write transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupBlockInventory {
    Missing,
    AlreadyHeld,
}

/// Read before pinning the database writer. A failed read or a partial
/// inventory must never be treated as an empty filter set.
pub fn inspect_managed_startup_blocks(
    specs: &[WfpFilterSpec],
) -> Result<StartupBlockInventory, PlatformError> {
    validate_startup_blocks(specs)?;
    read_only_filter_transaction(|token| {
        if verify_bound_static_replacement_in_transaction(token, &[], specs)? {
            Ok(StartupBlockInventory::Missing)
        } else {
            Ok(StartupBlockInventory::AlreadyHeld)
        }
    })
}

/// Restore exact per-user host blocks behind the complete legacy boot guard.
/// The ordinary filter set must be empty or already match the target exactly.
///
/// The caller must serialize policy writers and supply current authorization.
/// The authorization callback also runs inside the WFP transaction and must
/// not re-enter WFP. A failed or uncertain write leaves any committed blocks
/// in place. This operation never removes the guard or installs permits.
pub fn restore_managed_startup_blocks(
    specs: &[WfpFilterSpec],
    authorize: impl FnMut() -> Result<(), PlatformError>,
) -> Result<(), PlatformError> {
    restore_with(specs, authorize, write_native, |target| {
        require_complete_startup_boot_guard(verify_managed_static_filter_set_at_startup(target)?)
    })
}

fn restore_with(
    specs: &[WfpFilterSpec],
    mut authorize: impl FnMut() -> Result<(), PlatformError>,
    write: impl FnOnce(
        &[WfpFilterSpec],
        &mut dyn FnMut() -> Result<(), PlatformError>,
    ) -> Result<(), PlatformError>,
    verify_fresh: impl FnOnce(&[WfpFilterSpec]) -> Result<(), PlatformError>,
) -> Result<(), PlatformError> {
    validate_startup_blocks(specs)?;
    authorize()?;
    write(specs, &mut authorize)?;
    verify_fresh(specs)?;
    authorize()
}

fn validate_startup_blocks(specs: &[WfpFilterSpec]) -> Result<(), PlatformError> {
    if !supported_set(specs)
        || specs.iter().any(|spec| {
            spec.action != WfpAction::Block
                || spec.local_interface_luid.is_some()
                || BOOT_GUARD_IDS.contains(&spec.id)
        })
    {
        return Err(unconfirmed(
            "unsupported managed startup block specifications",
        ));
    }

    Ok(())
}

fn restore_in_write(
    specs: &[WfpFilterSpec],
    authorize: &mut dyn FnMut() -> Result<(), PlatformError>,
    inspect: impl FnOnce(&[WfpFilterSpec]) -> Result<bool, PlatformError>,
    mut add: impl FnMut(&WfpFilterSpec) -> Result<(), PlatformError>,
    verify: impl FnOnce(&[WfpFilterSpec]) -> Result<(), PlatformError>,
) -> Result<(), PlatformError> {
    authorize()?;
    let needs_restore = inspect(specs)?;
    authorize()?;
    if needs_restore {
        for spec in specs {
            add(spec)?;
        }
    }
    verify(specs)?;
    authorize()
}

fn write_native(
    specs: &[WfpFilterSpec],
    authorize: &mut dyn FnMut() -> Result<(), PlatformError>,
) -> Result<(), PlatformError> {
    let mut session = StartupWriteSession {
        token: Some(wfp_engine::engine_open()?),
        in_transaction: false,
    };
    let token = session
        .token
        .as_ref()
        .ok_or_else(|| unconfirmed("missing startup restore engine session"))?;
    wfp_transaction::transaction_begin(token)?;
    session.in_transaction = true;
    restore_in_write(
        specs,
        authorize,
        |target| verify_bound_static_replacement_in_transaction(token, &[], target),
        |spec| add_filter(token, spec).map(|_| ()),
        |target| {
            require_complete_startup_boot_guard(verify_startup_static_policy_in_transaction(
                token, target,
            )?)
        },
    )?;
    wfp_transaction::transaction_commit(token)?;
    session.in_transaction = false;
    let token = session
        .token
        .take()
        .ok_or_else(|| unconfirmed("missing startup restore engine session"))?;
    wfp_engine::engine_close(token)
}

struct StartupWriteSession {
    token: Option<WfpEngineToken>,
    in_transaction: bool,
}

impl Drop for StartupWriteSession {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            if self.in_transaction {
                wfp_transaction::transaction_abort(&token);
            }
            let _ = wfp_engine::engine_close(token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    fn block() -> WfpFilterSpec {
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

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Event {
        Authorize(u32),
        Begin,
        Inspect,
        Add,
        VerifyStaged,
        Commit,
        VerifyFresh,
    }

    use Event::*;

    #[derive(Default)]
    struct Faults {
        deny_at: Option<u32>,
        unreadable_source: bool,
        bad_staged_readback: bool,
        bad_fresh_readback: bool,
    }

    fn attempt(
        specs: &[WfpFilterSpec],
        initially_empty: bool,
        faults: Faults,
    ) -> (Result<(), PlatformError>, Vec<Event>) {
        let events = RefCell::new(Vec::new());
        let checks = Cell::new(0);
        let result = restore_with(
            specs,
            || {
                let at = checks.get();
                checks.set(at + 1);
                events.borrow_mut().push(Authorize(at));
                if faults.deny_at == Some(at) {
                    return Err(unconfirmed("policy revision changed"));
                }
                Ok(())
            },
            |expected, authorize| {
                events.borrow_mut().push(Begin);
                restore_in_write(
                    expected,
                    authorize,
                    |target| {
                        assert_eq!(target, specs);
                        events.borrow_mut().push(Inspect);
                        if faults.unreadable_source {
                            return Err(unconfirmed("boot guard or source inventory differs"));
                        }
                        Ok(initially_empty)
                    },
                    |spec| {
                        assert!(specs.contains(spec));
                        events.borrow_mut().push(Add);
                        Ok(())
                    },
                    |target| {
                        assert_eq!(target, specs);
                        events.borrow_mut().push(VerifyStaged);
                        if faults.bad_staged_readback {
                            return Err(unconfirmed("staged block or boot guard differs"));
                        }
                        Ok(())
                    },
                )?;
                events.borrow_mut().push(Commit);
                Ok(())
            },
            |target| {
                assert_eq!(target, specs);
                events.borrow_mut().push(VerifyFresh);
                if faults.bad_fresh_readback {
                    return Err(unconfirmed("committed readback differs"));
                }
                Ok(())
            },
        );
        (result, events.into_inner())
    }

    #[test]
    fn managed_startup_restore_adds_only_missing_blocks_then_rechecks_after_commit() {
        let v4 = block();
        let v6 = WfpFilterSpec {
            id: WfpFilterId::from_raw(2),
            layer: WfpLayerKey::AleAuthConnectV6,
            remote_ip: None,
            remote_subnet_v6: Some(("2001:db8::1".parse().expect("IPv6 host"), 128)),
            ..v4.clone()
        };
        let (result, events) = attempt(&[v4, v6], true, Faults::default());
        result.expect("restore only the missing hard blocks");
        assert_eq!(
            events,
            [
                Authorize(0),
                Begin,
                Authorize(1),
                Inspect,
                Authorize(2),
                Add,
                Add,
                VerifyStaged,
                Authorize(3),
                Commit,
                VerifyFresh,
                Authorize(4),
            ],
        );
    }

    #[test]
    fn managed_startup_restore_revalidates_exact_target_without_adding_rows() {
        let (result, events) = attempt(&[block()], false, Faults::default());
        result.expect("retry with exact blocks and guard");
        assert!(!events.contains(&Add));
        assert!(events.contains(&VerifyStaged));
        assert_eq!(
            events[events.len() - 3..],
            [Commit, VerifyFresh, Authorize(4)],
        );
    }

    #[test]
    fn managed_startup_restore_refuses_unscoped_or_permitting_specs_before_wfp() {
        let ordinary = block();
        let permit = WfpFilterSpec {
            action: WfpAction::Permit,
            ..ordinary.clone()
        };
        let conditional = WfpFilterSpec {
            local_interface_luid: Some(5),
            ..ordinary.clone()
        };
        let unscoped = WfpFilterSpec {
            user_sid: None,
            ..ordinary.clone()
        };
        let reserved = WfpFilterSpec {
            id: BOOT_GUARD_IDS[0],
            ..ordinary.clone()
        };
        let wrong_layer = WfpFilterSpec {
            layer: WfpLayerKey::OutboundTransportV4,
            ..ordinary.clone()
        };
        for specs in [
            vec![],
            vec![permit],
            vec![conditional],
            vec![unscoped],
            vec![reserved],
            vec![wrong_layer],
            vec![ordinary.clone(), ordinary],
        ] {
            let (result, events) = attempt(&specs, true, Faults::default());
            assert!(result.is_err());
            assert!(events.is_empty());
        }
    }

    #[test]
    fn managed_startup_restore_never_adds_over_an_unconfirmed_source() {
        let (result, events) = attempt(
            &[block()],
            true,
            Faults {
                unreadable_source: true,
                ..Faults::default()
            },
        );
        assert!(result.is_err());
        assert_eq!(events, [Authorize(0), Begin, Authorize(1), Inspect]);
    }

    #[test]
    fn managed_startup_restore_cannot_commit_after_losing_authority_or_staged_readback() {
        for faults in [
            Faults {
                deny_at: Some(3),
                ..Faults::default()
            },
            Faults {
                bad_staged_readback: true,
                ..Faults::default()
            },
        ] {
            let (result, events) = attempt(&[block()], true, faults);
            assert!(result.is_err());
            assert!(events.contains(&Add));
            assert!(events.contains(&VerifyStaged));
            assert!(!events.contains(&Commit));
        }
    }

    #[test]
    fn managed_startup_restore_refuses_success_on_fresh_readback_or_authority_failure() {
        for faults in [
            Faults {
                deny_at: Some(4),
                ..Faults::default()
            },
            Faults {
                bad_fresh_readback: true,
                ..Faults::default()
            },
        ] {
            let (result, events) = attempt(&[block()], true, faults);
            assert!(result.is_err());
            assert!(events.contains(&Commit));
            assert!(events.contains(&VerifyFresh));
        }
    }
}
