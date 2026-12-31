//! DNS authority belongs to one activation coordinator. Loading a selected
//! owner from storage never creates a grant.
use std::sync::{Arc, Mutex, RwLock};

use nrr_domain::managed_policy::ManagedPolicySnapshot;
use nrr_storage::managed_policy_transition::{ManagedTransitionManifest, MAX_SUBJECTS};

#[derive(Default, Clone)]
pub(crate) struct ManagedDnsAuthority {
    live: Arc<RwLock<State>>,
    deferred: Option<Arc<Mutex<Option<DnsPublication>>>>,
}

struct DnsPublication {
    target: ManagedPolicySnapshot,
    state: State,
}

#[derive(Default)]
enum State {
    #[default]
    Independent,
    Held,
    Applied(Arc<Applied>),
}

#[derive(Debug)]
struct Applied {
    owner: String,
    subjects: Vec<String>,
}

/// One verified policy generation and the actual users of this DNS attempt.
/// No caller SID is inferred from the policy owner. An Arc identity cannot
/// be reused while a previous DNS attempt still holds its generation.
#[derive(Clone, Debug)]
pub struct ManagedDnsBinding {
    applied: Arc<Applied>,
    pub(crate) books_stamp: u64,
    pub(crate) users: Vec<String>,
}

impl ManagedDnsBinding {
    /// The book must be the one selected by the applied generation, even
    /// when its owner is currently signed out.
    pub(crate) fn owner(&self) -> &str {
        &self.applied.owner
    }

    pub(crate) fn matches(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.applied, &other.applied)
            && self.users == other.users
            && self.books_stamp == other.books_stamp
    }
}

#[derive(Clone, Debug)]
pub enum ManagedDnsScope {
    Independent,
    Unavailable,
    Shared(ManagedDnsBinding),
}

impl ManagedDnsAuthority {
    pub(crate) fn defer_publication(&self) -> Self {
        Self {
            live: Arc::clone(&self.live),
            deferred: Some(Arc::default()),
        }
    }

    pub(crate) fn publish_verified(&self, current: &ManagedPolicySnapshot) -> bool {
        let publication = self
            .deferred
            .as_ref()
            .and_then(|pending| pending.lock().ok()?.take());
        let Some(publication) = publication.filter(|publication| &publication.target == current)
        else {
            return false;
        };
        let Ok(mut live) = self.live.write() else {
            return false;
        };
        *live = publication.state;
        true
    }

    pub(super) fn independent(&self, target: &ManagedPolicySnapshot) {
        self.publish_or_defer(target, State::Independent);
    }

    pub(crate) fn hold(&self) {
        if let Ok(mut state) = self.live.write() {
            *state = State::Held;
        }
    }

    /// Publish after verified retirement or fresh OS attestation of the
    /// stable plan. Each publication invalidates in-flight DNS bindings.
    pub(super) fn finish(
        &self,
        target: &ManagedPolicySnapshot,
        manifest: &ManagedTransitionManifest,
    ) {
        let next = if let Some(owner) = target.effective_owner() {
            State::Applied(Arc::new(Applied {
                owner: owner.as_stored().to_owned(),
                subjects: manifest
                    .subjects()
                    .iter()
                    .map(|s| s.principal.as_stored().to_owned())
                    .collect(),
            }))
        } else {
            State::Independent
        };
        self.publish_or_defer(target, next);
    }

    fn publish_or_defer(&self, target: &ManagedPolicySnapshot, next: State) {
        if let Some(deferred) = self.deferred.as_ref() {
            if let Ok(mut pending) = deferred.lock() {
                *pending = Some(DnsPublication {
                    target: target.clone(),
                    state: next,
                });
            }
        } else if let Ok(mut state) = self.live.write() {
            *state = next;
        }
    }

    pub(crate) fn scope(&self, users: impl FnOnce() -> Option<Vec<String>>) -> ManagedDnsScope {
        let applied = {
            let Ok(state) = self.live.read() else {
                return ManagedDnsScope::Unavailable;
            };
            match &*state {
                State::Independent => return ManagedDnsScope::Independent,
                State::Held => return ManagedDnsScope::Unavailable,
                State::Applied(grant) => Arc::clone(grant),
            }
        };
        // Do not call into platform enumeration while holding a publication lock.
        let Some(mut users) = users() else {
            return ManagedDnsScope::Unavailable;
        };
        if users.is_empty()
            || users.len() > MAX_SUBJECTS
            || users.iter().any(|id| {
                id.is_empty() || id.len() > 184 || applied.subjects.binary_search(id).is_err()
            })
        {
            return ManagedDnsScope::Unavailable;
        }
        users.sort_unstable();
        users.dedup();
        if !self
            .live
            .read()
            .is_ok_and(|state| matches!(&*state, State::Applied(now) if Arc::ptr_eq(&applied, now)))
        {
            return ManagedDnsScope::Unavailable;
        }
        ManagedDnsScope::Shared(ManagedDnsBinding {
            applied,
            users,
            books_stamp: 0,
        })
    }

    #[cfg(test)]
    pub(crate) fn publish_for_test(&self, owner: &str, subjects: &[&str]) {
        use nrr_domain::{
            managed_policy::ManagedPolicyConfiguration, user_principal::UserPrincipal,
        };
        use nrr_storage::managed_policy_transition::ManagedTransitionSubject;
        let config = ManagedPolicyConfiguration::new(
            true,
            Some(UserPrincipal::from_stored(owner).expect("owner")),
        )
        .expect("config");
        let manifest = ManagedTransitionManifest::new(
            "test".into(),
            subjects
                .iter()
                .map(|s| ManagedTransitionSubject {
                    principal: UserPrincipal::from_stored(s).expect("subject"),
                    previous_plan: vec![1],
                    proposed_plan: vec![2],
                })
                .collect(),
        )
        .expect("manifest");
        self.finish(&ManagedPolicySnapshot::new(config, 1), &manifest);
    }
}
