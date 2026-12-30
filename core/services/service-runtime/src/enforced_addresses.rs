//! Per-principal IPv4 permit membership from the last complete WFP readback.
//!
//! ## Why this exists separately from the FQDN cache
//!
//! Before handing a rule host's addresses to a client, the resolver has to know
//! whether a connection to them will be carried by the policy or dropped by it.
//! The FQDN cache answers a different question: "has this name ever resolved to
//! this address". The two diverge by a whole apply cycle — the cache learns a
//! fact the instant the answer arrives, while the route and the kill-switch pin
//! that make the address usable land on the next reconcile (10 s at the median
//! on the machine that reported this). Answering from the cache would let every
//! answer in the window go out ahead of its own enforcement, dropping the
//! client's first connect.
//!
//! The two also diverge in the steady state, in both directions: the pin set is
//! trimmed every pass (a main-link-claimed address is deliberately not pinned),
//! per-app destination lists have a cap that evicts, and a CDN hands out new
//! addresses for a name whose old ones are still cached.
//!
//! The apply publishes permits found in a complete readback of its replacement
//! set. The resolver uses this snapshot to avoid repeating unnecessary
//! reconciliation. A permit alone cannot establish the selected route or
//! first-packet protection.
//!
//! ## Bounds and staleness
//!
//! In-memory, per service run, one address set per principal. Replacing or
//! removing filters clears the old set. Skipped filters or an unavailable
//! readback leave the set empty. External changes after a readback are outside
//! this snapshot.

use crate::per_sid_orchestrator::BookSource;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex, OnceLock};

/// Identity of the inputs used to compile a book. This is not a packet proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReadbackBook {
    source: BookSource,
    generation: u64,
}

impl ReadbackBook {
    pub(crate) fn new(source: &BookSource, generation: u64) -> Option<Self> {
        matches!(
            source,
            BookSource::Stored { .. } | BookSource::Applying { .. }
        )
        .then(|| Self {
            source: source.clone(),
            generation,
        })
    }
}

fn stored_identity(book: &BookSource) -> Option<(&str, &str, &str)> {
    match book {
        BookSource::Stored {
            owner,
            revision_id,
            content_hash,
            ..
        } => Some((owner, revision_id, content_hash)),
        _ => None,
    }
}

/// What the last complete WFP readback confirmed as a permit, keyed by SID.
#[derive(Default)]
pub struct EnforcedAddressRegister {
    state: Mutex<RegisterState>,
}

#[derive(Default)]
struct RegisterState {
    per_sid: HashMap<String, Arc<HashSet<Ipv4Addr>>>,
    books: HashMap<String, ReadbackBook>,
    verified_paths: HashMap<String, HashSet<(IpAddr, NonZeroU64)>>,
    pending: HashMap<String, Arc<()>>,
}

/// Identifies one readback. A withdrawal or newer readback invalidates it.
pub(crate) struct ReadbackTicket {
    sid: String,
    marker: Arc<()>,
    book: Option<ReadbackBook>,
}

impl ReadbackTicket {
    pub(crate) fn sid(&self) -> &str {
        &self.sid
    }
}

impl EnforcedAddressRegister {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn begin_readback_for_book(
        &self,
        sid: &str,
        book: Option<&ReadbackBook>,
    ) -> ReadbackTicket {
        let mut ticket = self.begin_readback(sid);
        ticket.book = book.cloned();
        ticket
    }

    pub(crate) fn book_matches(&self, sid: &str, book: Option<&ReadbackBook>) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .books
            .get(sid)
            == book
    }

    /// Begin a readback and withdraw old evidence until it completes.
    pub(crate) fn begin_readback(&self, sid: &str) -> ReadbackTicket {
        let marker = Arc::new(());
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.per_sid.remove(sid);
        state.books.remove(sid);
        state.verified_paths.remove(sid);
        state.pending.insert(sid.to_string(), Arc::clone(&marker));
        ReadbackTicket {
            sid: sid.to_string(),
            marker,
            book: None,
        }
    }

    /// Publish only if this readback has not been superseded or withdrawn.
    #[cfg(test)]
    pub(crate) fn complete_readback<I: IntoIterator<Item = Ipv4Addr>>(
        &self,
        ticket: ReadbackTicket,
        addresses: I,
    ) -> bool {
        self.complete_managed_readback(ticket, addresses, HashSet::new())
    }

    /// Publish the additional corroborated per-destination filter conditions
    /// under the same readback ticket as the ordinary permit membership.
    pub(crate) fn complete_managed_readback<I: IntoIterator<Item = Ipv4Addr>>(
        &self,
        ticket: ReadbackTicket,
        addresses: I,
        verified: HashSet<(IpAddr, NonZeroU64)>,
    ) -> bool {
        let set: HashSet<Ipv4Addr> = addresses.into_iter().collect();
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if !state
            .pending
            .get(&ticket.sid)
            .is_some_and(|marker| Arc::ptr_eq(marker, &ticket.marker))
        {
            return false;
        }
        state.pending.remove(&ticket.sid);
        if let Some(book) = ticket.book {
            state.books.insert(ticket.sid.clone(), book);
            if !verified.is_empty() {
                state.verified_paths.insert(ticket.sid.clone(), verified);
            }
        }
        state.per_sid.insert(ticket.sid, Arc::new(set));
        true
    }

    /// Every named subject needs the current stored book and matching filter
    /// conditions for each address on the interface read back with its route.
    pub(crate) fn managed_paths_match(
        &self,
        subjects: &[(String, BookSource)],
        addresses: &[IpAddr],
        link: NonZeroU64,
    ) -> bool {
        let Some(identity) = subjects.first().and_then(|(_, book)| stored_identity(book)) else {
            return false;
        };
        let Ok(state) = self.state.lock() else {
            return false;
        };
        !addresses.is_empty()
            && subjects.iter().all(|(sid, current)| {
                stored_identity(current) == Some(identity)
                    && state
                        .books
                        .get(sid)
                        .is_some_and(|book| &book.source == current)
                    && state.verified_paths.get(sid).is_some_and(|verified| {
                        addresses.iter().all(|ip| verified.contains(&(*ip, link)))
                    })
            })
    }

    /// Discard a failed read without cancelling a newer read for the same SID.
    pub(crate) fn cancel_readback(&self, ticket: ReadbackTicket) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state
            .pending
            .get(&ticket.sid)
            .is_some_and(|marker| Arc::ptr_eq(marker, &ticket.marker))
        {
            state.pending.remove(&ticket.sid);
        }
    }

    #[cfg(test)]
    pub(crate) fn publish<I: IntoIterator<Item = Ipv4Addr>>(&self, sid: &str, addresses: I) {
        let ticket = self.begin_readback(sid);
        self.complete_readback(ticket, addresses);
    }

    /// Drop `sid` entirely — the principal's filters were removed, so nothing
    /// of theirs is enforced any more.
    pub fn forget(&self, sid: &str) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.per_sid.remove(sid);
        state.books.remove(sid);
        state.verified_paths.remove(sid);
        state.pending.remove(sid);
    }

    /// `sid`'s enforced set. Empty when the principal has never applied — which
    /// is the truth, not a missing answer.
    pub fn snapshot(&self, sid: &str) -> Arc<HashSet<Ipv4Addr>> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .per_sid
            .get(sid)
            .map(Arc::clone)
            .unwrap_or_default()
    }

    /// Capture the requested principals under one lock so a DNS answer cannot
    /// combine sets from different register states. Published sets are immutable.
    pub fn snapshots(&self, sids: &[String]) -> Vec<Arc<HashSet<Ipv4Addr>>> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        sids.iter()
            .map(|sid| state.per_sid.get(sid).map(Arc::clone).unwrap_or_default())
            .collect()
    }

    /// Whether the last complete readback showed a permit for `sid` and `ip`.
    pub fn is_enforced(&self, sid: &str, ip: Ipv4Addr) -> bool {
        self.snapshot(sid).contains(&ip)
    }
}

static GLOBAL_ENFORCED_ADDRESSES: OnceLock<Arc<EnforcedAddressRegister>> = OnceLock::new();

/// Process-wide register. The per-SID apply publishes into it; the resolver
/// reads it while choosing which addresses to answer with. Tests construct
/// [`EnforcedAddressRegister`] directly and never touch this.
pub fn global_enforced_addresses() -> Arc<EnforcedAddressRegister> {
    GLOBAL_ENFORCED_ADDRESSES
        .get_or_init(|| Arc::new(EnforcedAddressRegister::new()))
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::per_sid_orchestrator::BookSource;

    fn ip(d: u8) -> Ipv4Addr {
        Ipv4Addr::new(203, 0, 113, d)
    }

    #[test]
    fn managed_readback_requires_one_owner_and_revision_with_per_subject_fields() {
        let register = EnforcedAddressRegister::new();
        let stored =
            |owner: &str, revision: &str, hash: &str, include_subdomains| BookSource::Stored {
                owner: owner.to_owned(),
                revision_id: revision.to_owned(),
                content_hash: hash.to_owned(),
                include_subdomains,
                verify_generation: 1,
                any_zone_generation: 1,
                override_generation: 1,
            };
        let alice = stored("owner-a", "current", "signed", true);
        let link = NonZeroU64::MIN;
        let address = ip(61);
        let addresses = [IpAddr::V4(address)];
        let publish = |sid, book: &BookSource| {
            let book = ReadbackBook::new(book, 9).expect("stored book");
            let ticket = register.begin_readback_for_book(sid, Some(&book));
            assert!(register.complete_managed_readback(
                ticket,
                [address],
                HashSet::from([(addresses[0], link)]),
            ));
        };
        publish("A", &alice);
        for (bob, expected) in [
            (stored("owner-a", "current", "signed", false), true),
            (stored("owner-b", "current", "signed", false), false),
            (stored("owner-a", "old", "signed", false), false),
            (stored("owner-a", "current", "different", false), false),
        ] {
            publish("B", &bob);
            let books = [("A".into(), alice.clone()), ("B".into(), bob)];
            assert_eq!(
                register.managed_paths_match(&books, &addresses, link),
                expected
            );
        }
    }

    #[test]
    fn managed_readback_matches_each_subjects_book_address_and_link() {
        let register = EnforcedAddressRegister::new();
        let revision = |name: &str| BookSource::Stored {
            owner: "owner".into(),
            revision_id: name.into(),
            content_hash: "hash".into(),
            include_subdomains: true,
            verify_generation: 1,
            any_zone_generation: 1,
            override_generation: 1,
        };
        let source = revision("active");
        let book = ReadbackBook::new(&source, 7).expect("stored book");
        let addresses = [IpAddr::V4(ip(40)), "2001:4860::1".parse().expect("IPv6")];
        let link = NonZeroU64::MIN;
        let other_link = NonZeroU64::new(2).expect("second interface");
        let mut subjects = [("A".into(), source.clone()), ("B".into(), source)];
        let verified_on = |link| addresses.into_iter().map(|ip| (ip, link)).collect();

        let alice = register.begin_readback_for_book("A", Some(&book));
        assert!(register.complete_managed_readback(alice, [ip(40)], verified_on(link)));
        let bob = register.begin_readback_for_book("B", Some(&book));
        assert!(register.complete_readback(bob, [ip(40)]));
        assert!(!register.managed_paths_match(&subjects, &addresses, link));

        let bob = register.begin_readback_for_book("B", Some(&book));
        assert!(register.complete_managed_readback(bob, [ip(40)], verified_on(other_link)));
        assert!(!register.managed_paths_match(&subjects, &addresses, link));

        let bob = register.begin_readback_for_book("B", Some(&book));
        assert!(register.complete_managed_readback(bob, [ip(40)], verified_on(link)));
        assert!(register.managed_paths_match(&subjects, &addresses, link));
        subjects[1].1 = revision("changed");
        assert!(!register.managed_paths_match(&subjects, &addresses, link));
        subjects[1].1 = revision("active");
        register.forget("B");
        assert!(!register.managed_paths_match(&subjects, &addresses, link));
    }

    #[test]
    fn unchanged_addresses_do_not_confirm_a_different_book_generation() {
        let reg = EnforcedAddressRegister::new();
        let source = BookSource::Stored {
            owner: "owner".into(),
            revision_id: "revision".into(),
            content_hash: "hash".into(),
            include_subdomains: true,
            verify_generation: 1,
            any_zone_generation: 1,
            override_generation: 1,
        };
        let book = ReadbackBook::new(&source, 7).expect("stored book");
        let ticket = reg.begin_readback_for_book("A", Some(&book));
        assert!(reg.complete_readback(ticket, [ip(50)]));
        assert!(reg.book_matches("A", Some(&book)));
        let next = ReadbackBook::new(&source, 8).expect("stored book");
        assert!(!reg.book_matches("A", Some(&next)));
        reg.forget("A");
        assert!(!reg.book_matches("A", Some(&book)));
    }

    #[test]
    fn a_failed_old_readback_cannot_cancel_a_new_book() {
        let reg = EnforcedAddressRegister::new();
        let source = BookSource::Applying {
            owner: "owner".into(),
            generation: 1,
            activation: None,
        };
        let old = ReadbackBook::new(&source, 1).expect("old book");
        let new = ReadbackBook::new(&source, 2).expect("new book");
        let old_ticket = reg.begin_readback_for_book("A", Some(&old));
        let new_ticket = reg.begin_readback_for_book("A", Some(&new));
        reg.cancel_readback(old_ticket);
        assert!(reg.complete_readback(new_ticket, [ip(51)]));
        assert!(reg.book_matches("A", Some(&new)));
        assert!(!reg.book_matches("A", Some(&old)));
        assert!(reg.is_enforced("A", ip(51)));
    }

    #[test]
    fn untracked_books_cannot_label_a_readback() {
        assert!(ReadbackBook::new(&BookSource::Untracked, 1).is_none());
        assert!(ReadbackBook::new(&BookSource::NoPolicy, 1).is_none());
    }

    #[test]
    fn an_unpublished_principal_enforces_nothing() {
        let reg = EnforcedAddressRegister::new();
        assert!(!reg.is_enforced("S-1-5-21-A", ip(50)));
        assert!(reg.snapshot("S-1-5-21-A").is_empty());
    }

    #[test]
    fn publish_replaces_rather_than_accumulates() {
        let reg = EnforcedAddressRegister::new();
        reg.publish("S-1-5-21-A", [ip(50), ip(51)]);
        assert!(reg.is_enforced("S-1-5-21-A", ip(50)));

        // The next apply no longer covers .50 — it must stop reading as
        // enforced, or the resolver keeps answering with a dead address.
        reg.publish("S-1-5-21-A", [ip(51)]);
        assert!(!reg.is_enforced("S-1-5-21-A", ip(50)));
        assert!(reg.is_enforced("S-1-5-21-A", ip(51)));
    }

    #[test]
    fn principals_do_not_see_each_others_addresses() {
        let reg = EnforcedAddressRegister::new();
        reg.publish("S-1-5-21-A", [ip(50)]);
        reg.publish("S-1-5-21-B", [ip(51)]);
        assert!(!reg.is_enforced("S-1-5-21-B", ip(50)));
        assert!(!reg.is_enforced("S-1-5-21-A", ip(51)));
    }

    #[test]
    fn forgetting_a_principal_clears_its_set() {
        let reg = EnforcedAddressRegister::new();
        reg.publish("S-1-5-21-A", [ip(50)]);
        reg.forget("S-1-5-21-A");
        assert!(!reg.is_enforced("S-1-5-21-A", ip(50)));
    }

    #[test]
    fn a_readback_finishing_after_withdrawal_must_not_restore_old_addresses() {
        let reg = EnforcedAddressRegister::new();
        // A readback started before withdrawal finishes after the policy was removed.
        let readback = reg.begin_readback("A");
        reg.forget("A");
        assert!(!reg.complete_readback(readback, [ip(50)]));
        assert!(!reg.is_enforced("A", ip(50)));
    }

    #[test]
    fn older_readback_cannot_overwrite_a_newer_one_or_another_principal() {
        let reg = EnforcedAddressRegister::new();
        let old = reg.begin_readback("A");
        let other = reg.begin_readback("B");
        let new = reg.begin_readback("A");
        assert!(reg.complete_readback(new, [ip(51)]));
        assert!(reg.complete_readback(other, [ip(52)]));
        assert!(!reg.complete_readback(old, [ip(50)]));
        assert!(reg.is_enforced("A", ip(51)));
        assert!(reg.is_enforced("B", ip(52)));
        assert!(!reg.is_enforced("A", ip(50)));
    }

    #[test]
    fn answer_snapshots_survive_replacement_and_removal() {
        let reg = EnforcedAddressRegister::new();
        reg.publish("A", [ip(50)]);
        reg.publish("B", [ip(51)]);
        let snapshots = reg.snapshots(&["A".to_owned(), "B".to_owned()]);
        reg.publish("A", [ip(52)]);
        reg.forget("B");
        assert!(snapshots[0].contains(&ip(50)));
        assert!(snapshots[1].contains(&ip(51)));
        assert!(!reg.is_enforced("A", ip(50)));
        assert!(!reg.is_enforced("B", ip(51)));
    }
}
