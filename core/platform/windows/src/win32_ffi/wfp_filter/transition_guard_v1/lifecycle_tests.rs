use super::*;
use std::net::Ipv4Addr;

pub(super) fn expected() -> ExpectedPairV1 {
    ExpectedPairV1::new(
        71,
        "S-1-5-21-1-2-3-1000",
        Ipv4Addr::new(192, 0, 2, 55).into(),
        Some(17),
        Some(17),
    )
    .expect("fixture")
}

#[derive(Default)]
struct Fixture {
    existing_sublayer: bool,
    existing_key: Option<GUID>,
    fail_block_add: bool,
    wrong_layer: bool,
    fail_filter_readback: bool,
    commit_ack_lost: bool,
    active: Option<Access>,
    committed: bool,
    writes: usize,
    events: Vec<&'static str>,
}

impl TransactionEngine for Fixture {
    fn begin(&mut self, access: Access) -> Result<(), PlatformError> {
        assert!(self.active.replace(access).is_none());
        self.events.push(match access {
            Access::Read => "begin read",
            Access::Write => "begin write",
        });
        Ok(())
    }

    fn commit(&mut self) -> Result<(), PlatformError> {
        let access = self.active.take().expect("active transaction");
        self.events.push("commit");
        if access == Access::Write {
            self.committed = true;
            if self.commit_ack_lost {
                return Err(unconfirmed("commit reply lost"));
            }
        }
        Ok(())
    }

    fn abort(&mut self) {
        self.active.take();
        self.events.push("abort");
    }
}

impl GuardEngine for Fixture {
    fn sublayer_exists(&mut self) -> Result<bool, PlatformError> {
        assert_eq!(self.active, Some(Access::Write));
        Ok(self.existing_sublayer)
    }

    fn key_exists(&mut self, key: GUID) -> Result<bool, PlatformError> {
        assert_eq!(self.active, Some(Access::Write));
        Ok(self.existing_key == Some(key))
    }

    fn add_sublayer(&mut self, _: &ExpectedPairV1) -> Result<(), PlatformError> {
        assert_eq!(self.active, Some(Access::Write));
        self.events.push("add layer");
        self.writes += 1;
        Ok(())
    }

    fn add_filter(&mut self, _: &ExpectedPairV1, slot: Slot) -> Result<(), PlatformError> {
        assert_eq!(self.active, Some(Access::Write));
        self.events.push(match slot {
            Slot::Permit => "add permit",
            Slot::Block => "add block",
        });
        self.writes += 1;
        if slot == Slot::Block && self.fail_block_add {
            return Err(unconfirmed("second add failed"));
        }
        Ok(())
    }

    fn verify_sublayer(&mut self, _: &ExpectedPairV1) -> Result<bool, PlatformError> {
        assert_eq!(self.active, Some(Access::Read));
        self.events.push("read layer");
        Ok(!self.wrong_layer)
    }

    fn verify_filters(&mut self, _: &ExpectedPairV1) -> Result<bool, PlatformError> {
        assert_eq!(self.active, Some(Access::Read));
        self.events.push("read filters");
        if self.fail_filter_readback {
            return Err(unconfirmed("lookup failed"));
        }
        Ok(true)
    }

    fn verify_acls(&mut self) -> Result<bool, PlatformError> {
        assert_eq!(self.active, Some(Access::Read));
        Ok(true)
    }
}

#[test]
fn any_existing_layer_or_reserved_filter_key_prevents_all_writes() {
    let expected = expected();
    for mut engine in [
        Fixture {
            existing_sublayer: true,
            ..Fixture::default()
        },
        Fixture {
            existing_key: Some(expected.keys()[3]),
            ..Fixture::default()
        },
    ] {
        assert!(create_exclusive(&mut engine, &expected).is_err());
        assert_eq!(engine.writes, 0);
        assert_eq!(engine.events, ["begin write", "abort"]);
    }
}

#[test]
fn a_failed_block_add_aborts_the_whole_transaction() {
    let mut engine = Fixture {
        fail_block_add: true,
        ..Fixture::default()
    };
    assert!(create_exclusive(&mut engine, &expected()).is_err());
    assert!(!engine.committed);
    assert_eq!(
        engine.events,
        [
            "begin write",
            "add layer",
            "add permit",
            "add block",
            "abort"
        ],
    );
}

#[test]
fn uncertain_commit_or_failed_readback_preserves_the_possible_hold() {
    let expected = expected();
    let mut uncertain = Fixture {
        commit_ack_lost: true,
        ..Fixture::default()
    };
    assert!(create_exclusive(&mut uncertain, &expected).is_err());
    assert!(uncertain.committed);

    let mut engine = Fixture {
        fail_filter_readback: true,
        ..Fixture::default()
    };
    create_exclusive(&mut engine, &expected).expect("commit");
    assert!(verify_existing(&mut engine, &expected).is_err());
    assert!(engine.committed);
    assert_eq!(engine.writes, 3);
    assert_eq!(
        &engine.events[5..],
        ["begin read", "read layer", "read filters", "abort"],
    );
}

#[test]
fn unexpected_sublayer_prevents_acceptance_even_with_an_exact_pair() {
    let mut engine = Fixture {
        wrong_layer: true,
        ..Fixture::default()
    };
    assert!(verify_existing(&mut engine, &expected()).is_err());
    assert_eq!(engine.events, ["begin read", "read layer", "abort"]);
    assert_eq!(engine.writes, 0);
}
